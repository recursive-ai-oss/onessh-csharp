using System.IO.Pipes;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>Relays the agent channels a server opens to the agent the caller named (<c>auth-agent-req@openssh.com</c>,
/// <c>PROTOCOL.agent</c>). The protocol layer refuses a channel unless a session of the connection asked for forwarding.</summary>
internal sealed class AgentForwarding(SshClientSettings settings)
{
    /// <summary>The most agent connections served at once.</summary>
    public const int MaxChannels = 16;

    private const string PipePrefix = @"\\.\pipe\";

    private readonly Lock _gate = new();
    private string? _agent;
    private int _open;

    /// <summary>Set once the server accepted a request: it sets forwarding up once and refuses to do so again.</summary>
    public volatile bool Accepted;

    /// <summary>Names the agent, before the first request for forwarding is sent. A connection has one: the server does not say
    /// which session an agent channel is for.</summary>
    public void Attach(string agent)
    {
        ArgumentException.ThrowIfNullOrEmpty(agent);
        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("A browser cannot reach an ssh-agent.");
        }

        lock (_gate)
        {
            if (_agent is not null && _agent != agent)
            {
                throw new InvalidOperationException("This connection already forwards another agent.");
            }

            _agent = agent;
        }
    }

    /// <summary>Takes a channel the server opened. False when no agent was named or too many are open: the caller refuses
    /// it.</summary>
    public bool TryAccept(uint channel, SshDriver driver, CancellationToken closing)
    {
        string agent;
        lock (_gate)
        {
            if (_agent is null || _open >= MaxChannels)
            {
                return false;
            }

            agent = _agent;
            _open++;
        }

        byte[] binding;
        lock (driver.Gate)
        {
            binding = AgentBinding.Message(driver.Engine, forwarding: true);
        }

        // Off the event loop. A failure is this channel's alone.
        _ = Task.Run(() => ServeAsync(agent, binding, channel, driver, closing), CancellationToken.None)
            .ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
        return true;
    }

    private async Task ServeAsync(string path, byte[] binding, uint channel, SshDriver driver, CancellationToken closing)
    {
        try
        {
            Stream? agent = null;
            try
            {
                using var deadline = new CancellationTokenSource(settings.ConnectWait, settings.TimeProvider);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(closing, deadline.Token);
                agent = await ConnectAsync(path, linked.Token).ConfigureAwait(false);
                await AgentBinding.SendAsync(agent, binding, linked.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or IOException or UnauthorizedAccessException or ArgumentException
                or OperationCanceledException or TimeoutException)
            {
                if (agent is not null)
                {
                    await agent.DisposeAsync().ConfigureAwait(false);
                }

                driver.Answer(engine => engine.RejectChannel(channel, SshChannelOpenFailureReason.ConnectFailed));
                return;
            }

            await using (agent.ConfigureAwait(false))
            {
                SshTunnelStream? tunnel = null;
                driver.Answer(engine =>
                {
                    DriverChannel accepted = driver.OpenStreams(channel).Channel;
                    engine.AcceptChannel(channel);
                    tunnel = SshTunnelStream.Accepted(accepted);
                });
                if (tunnel is null)
                {
                    return;
                }

                await using (tunnel.ConfigureAwait(false))
                {
                    await RelayAsync(tunnel, agent, closing).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            lock (_gate)
            {
                _open--;
            }
        }
    }

    private static async Task<Stream> ConnectAsync(string path, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsWindows() && path.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var pipe = new NamedPipeClientStream(".", path[PipePrefix.Length..], PipeDirection.InOut, PipeOptions.Asynchronous);
            try
            {
                await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
                return pipe;
            }
            catch
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // An agent that owes an answer has the authentication timeout to start it: long enough to confirm or touch a key.
    private async Task RelayAsync(SshTunnelStream tunnel, Stream agent, CancellationToken closing)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(closing);
        using var silent = new CancellationTokenSource(Timeout.InfiniteTimeSpan, settings.TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, silent.Token);
        TimeSpan patience = Protocol.TimeLimit.ForTimer(settings.Limits.AuthenticationTimeout);
        bool ended = false;

        async Task RequestsAsync()
        {
            byte[] buffer = new byte[16 * 1024];
            int count;
            while ((count = await tunnel.ReadAsync(buffer, linked.Token).ConfigureAwait(false)) > 0)
            {
                silent.CancelAfter(patience);
                await agent.WriteAsync(buffer.AsMemory(0, count), linked.Token).ConfigureAwait(false);
            }

            // The agent closes when it has answered; a pipe cannot be half closed.
            Volatile.Write(ref ended, true);
            if (agent is NetworkStream network)
            {
                silent.CancelAfter(patience);
                network.Socket.Shutdown(SocketShutdown.Send);
            }
            else
            {
                await stop.CancelAsync().ConfigureAwait(false);
            }
        }

        async Task RepliesAsync()
        {
            byte[] buffer = new byte[16 * 1024];
            int count;
            while ((count = await agent.ReadAsync(buffer, linked.Token).ConfigureAwait(false)) > 0)
            {
                if (!Volatile.Read(ref ended))
                {
                    silent.CancelAfter(Timeout.InfiniteTimeSpan);
                }

                await tunnel.WriteAsync(buffer.AsMemory(0, count), linked.Token).ConfigureAwait(false);
            }
        }

        Task requests = RequestsAsync();
        Task replies = RepliesAsync();

        // A failed request side ends both; a finished one leaves the replies to come.
        _ = requests.ContinueWith(
            static (_, state) => ((CancellationTokenSource)state!).Cancel(),
            stop, CancellationToken.None, TaskContinuationOptions.NotOnRanToCompletion, TaskScheduler.Default);
        await Task.WhenAny(replies, tunnel.Completion).ConfigureAwait(false);
        await stop.CancelAsync().ConfigureAwait(false);
        await Task.WhenAll(requests, replies).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }
}
