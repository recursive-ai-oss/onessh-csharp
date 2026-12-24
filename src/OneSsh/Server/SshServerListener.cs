using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

/// <summary>A listening server. <see cref="DrainAsync"/> stops it gently; <see cref="StopAsync"/> and disposing close its
/// connections at once.</summary>
public sealed class SshServerListener : IAsyncDisposable
{
    private readonly SshServerState _state;
    private readonly Socket _socket;
    private readonly CancellationTokenSource _accepting = new();
    private readonly CancellationTokenSource _abort = new();

    // Sockets of ended connections still being read out; beyond this many, one is closed at once.
    private const int MaxLingering = 64;
    private int _lingering;
    private readonly ConcurrentDictionary<ServerConnection, Task> _connections = new();

    private SshServerListener(SshServerState state, Socket socket)
    {
        _state = state;
        _socket = socket;
        LocalEndPoint = (IPEndPoint)socket.LocalEndPoint!;
        Completion = AcceptAsync();
    }

    /// <summary>Where it listens, with the port chosen when zero was asked for.</summary>
    public IPEndPoint LocalEndPoint { get; }

    /// <summary>Completes when the listener has stopped accepting; faults if accepting fails.</summary>
    public Task Completion { get; }

    // A connection stays listed until its handlers have returned and its state is disposed, which can be after its transport ended.
    internal int ListedConnections => _connections.Count;

    internal Task TransportsClosed => Task.WhenAll(_connections.Values);

    internal static SshServerListener Start(IPEndPoint endPoint, SshServerState state)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            // The IPv6 wildcard serves IPv4 clients too, whatever the system's default; a specific IPv6 address serves IPv6 only.
            if (endPoint.AddressFamily == AddressFamily.InterNetworkV6)
            {
                socket.DualMode = endPoint.Address.Equals(IPAddress.IPv6Any);
            }

            socket.Bind(endPoint);
            socket.Listen(512);
            return new SshServerListener(state, socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Stops accepting, closes every connection and waits for them, their session handlers and the disposal of their
    /// principals' <see cref="SshPrincipal.State"/>.
    /// <paramref name="cancellationToken"/> ends only the waiting: connections are closed either way.</summary>
    /// <exception cref="OperationCanceledException">A handler or a disposal was still running when the token was cancelled.</exception>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await StopAcceptingAsync().ConfigureAwait(false);
        await _abort.CancelAsync().ConfigureAwait(false);
        await WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stops accepting and lets running sessions finish: a connection takes no new session and is disconnected once none is
    /// running, at once when idle. Cancelling <paramref name="cancellationToken"/> closes what is left, without waiting for handlers
    /// that ignore it.</summary>
    public async Task DrainAsync(CancellationToken cancellationToken = default)
    {
        await StopAcceptingAsync().ConfigureAwait(false);
        foreach (ServerConnection connection in _connections.Keys)
        {
            connection.Drain();
        }

        try
        {
            await WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await _abort.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(_connections.Values).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await StopAcceptingAsync().ConfigureAwait(false);
        await _abort.CancelAsync().ConfigureAwait(false);
        await Task.WhenAll(_connections.Values).ConfigureAwait(false);
    }

    private async Task WaitAsync(CancellationToken cancellationToken)
    {
        // Connections are collected first: one that has nothing left to release removes itself from the table.
        ServerConnection[] connections = [.. _connections.Keys];
        await Task.WhenAll(_connections.Values).WaitAsync(cancellationToken).ConfigureAwait(false);
        await Task.WhenAll(connections.Select(c => c.Released)).WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task StopAcceptingAsync()
    {
        await _accepting.CancelAsync().ConfigureAwait(false);

        // Accepting adds to the table, so wait for it before anyone reads the table. A failure shows on Completion.
        await Completion.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private async Task AcceptAsync()
    {
        await Task.Yield();
        try
        {
            await AcceptLoopAsync(_socket.AcceptAsync, Accept, _accepting.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_accepting.IsCancellationRequested)
        {
        }
        finally
        {
            _socket.Dispose();
        }
    }

    // accept(2) also reports errors that belong to the connection being accepted (Linux passes pending network errors on, and says
    // to retry) and passing shortages of descriptors or memory. A remote peer or the network can cause these, so only an error about
    // the listening socket itself ends the loop. Errors in a row are slowed down so that a lasting one cannot spin.
    internal static async Task AcceptLoopAsync(
        Func<CancellationToken, ValueTask<Socket>> accept, Action<Socket> accepted, CancellationToken cancellationToken)
    {
        int failures = 0;
        while (!cancellationToken.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = await accept(cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException e) when (!IsListenerUnusable(e.SocketErrorCode))
            {
                failures = Math.Min(failures + 1, int.MaxValue - 1);
                await Task.Delay(PauseAfter(failures), cancellationToken).ConfigureAwait(false);
                continue;
            }

            failures = 0;
            accepted(socket);
        }
    }

    internal static bool IsListenerUnusable(SocketError error) => error is SocketError.NotSocket or SocketError.InvalidArgument
        or SocketError.OperationAborted or SocketError.Shutdown or SocketError.NotInitialized or SocketError.Fault;

    // Nothing for a short burst, which one bad connection after another can cause, then doubling from 1 ms to 100 ms.
    internal static TimeSpan PauseAfter(int failuresInARow) =>
        TimeSpan.FromMilliseconds(failuresInARow <= 16 ? 0 : Math.Min(1 << Math.Min(failuresInARow - 17, 7), 100));

    // A dual-mode socket names an IPv4 peer ::ffff:a.b.c.d, which an address rule written for IPv4 would not match.
    internal static EndPoint? Unmapped(EndPoint? endPoint) =>
        endPoint is IPEndPoint { Address.IsIPv4MappedToIPv6: true } ip ? new IPEndPoint(ip.Address.MapToIPv4(), ip.Port) : endPoint;

    private void Accept(Socket socket)
    {
        EndPoint? remote;
        try
        {
            remote = Unmapped(socket.RemoteEndPoint);
            socket.NoDelay = true;
        }
        catch (SocketException)
        {
            socket.Dispose();
            return;
        }

        if (_state.TryAdmit(out string? refusal, remote) is not { } admission)
        {
            _state.Audit(new SshRefusalAudit(_state.Time.GetUtcNow(), ServerConnection.NewId(), remote, null, "connection", refusal!));
            socket.Dispose();
            return;
        }

        var connection = new ServerConnection(_state, admission, remote) { LocalEndPoint = Unmapped(socket.LocalEndPoint) };
        var started = new TaskCompletionSource();
        Task task = ServeAsync(connection, socket, admission, started.Task);
        _connections[connection] = task;
        started.SetResult();
    }

    private async Task CloseAsync(Socket socket)
    {
        if (Interlocked.Increment(ref _lingering) <= MaxLingering)
        {
            await SocketLinger.DrainAsync(socket).ConfigureAwait(false);
        }

        Interlocked.Decrement(ref _lingering);
        socket.Dispose();
    }

    private async Task ServeAsync(ServerConnection connection, Socket socket, SshServerState.Admission admission, Task listed)
    {
        // Leave the accept loop, and do not remove the entry before it has been added.
        await listed.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
        try
        {
            using (admission)
            using (var stream = new NetworkStream(socket, ownsSocket: false))
            {
                await connection.RunAsync(stream, _abort.Token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // One connection's failure is its own; the audit events say what happened to it.
        }
        finally
        {
            // The connection has given up its places by now; the socket is all that a peer can still hold, and not many of those.
            await CloseAsync(socket).ConfigureAwait(false);

            // Not awaited: this task is the connection's transport, which disposing the listener waits for.
            _ = connection.Released.ContinueWith(
                _ => _connections.TryRemove(connection, out Task? _),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }
}
