using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh;

/// <summary>The server in one call. In a browser these throw <see cref="PlatformNotSupportedException"/>.</summary>
/// <remarks>Connection limits and per-principal session caps are counted across everything served with the same
/// <see cref="SshServerSettings"/> instance; a copy made with <c>with</c> counts on its own.</remarks>
[UnsupportedOSPlatform("browser")]
public static class SshServer
{
    private static readonly ConditionalWeakTable<SshServerSettings, SshServerState> States = new();

    /// <summary>Listens on <paramref name="endPoint"/> and serves every connection until the returned listener is stopped.
    /// <paramref name="cancellationToken"/> covers only the start.</summary>
    /// <exception cref="ArgumentException">There is no host key, or the server limits are inconsistent.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">The end point cannot be listened on.</exception>
    public static Task<SshServerListener> ListenAsync(IPEndPoint endPoint, SshServerSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        ArgumentNullException.ThrowIfNull(settings);
        ThrowInBrowser();
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(SshServerListener.Start(endPoint, StateOf(settings)));
    }

    /// <summary>Serves until <paramref name="cancellationToken"/> is cancelled, then drains for up to 30 seconds and returns.
    /// </summary>
    public static Task RunAsync(IPEndPoint endPoint, SshServerSettings settings, CancellationToken cancellationToken) =>
        RunAsync(endPoint, settings, TimeSpan.FromSeconds(30), onListening: null, cancellationToken);

    /// <summary>Listens on <paramref name="endPoint"/> and serves until <paramref name="cancellationToken"/> is cancelled. It then
    /// stops accepting and lets sessions that are running finish (see <see cref="SshServerListener.DrainAsync"/>), disconnecting
    /// what is left after <paramref name="drainTimeout"/>. Cancellation is the normal end: the task completes without an
    /// exception.</summary>
    /// <param name="endPoint">Where to listen.</param>
    /// <param name="settings">The server.</param>
    /// <param name="drainTimeout">How long sessions may take to finish; zero disconnects at once.</param>
    /// <param name="onListening">Told the address once it is listening, which names the port when <paramref name="endPoint"/>
    /// has port 0.</param>
    /// <param name="cancellationToken">Ends the server.</param>
    /// <exception cref="ArgumentException">There is no host key, or the server limits are inconsistent.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">The end point cannot be listened on, or listening failed.</exception>
    public static async Task RunAsync(IPEndPoint endPoint, SshServerSettings settings, TimeSpan drainTimeout, Action<IPEndPoint>? onListening,
        CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(drainTimeout, TimeSpan.Zero);
        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        await using SshServerListener listener = await ListenAsync(endPoint, settings, CancellationToken.None).ConfigureAwait(false);
        onListening?.Invoke(listener.LocalEndPoint);
        await listener.Completion.WaitAsync(cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (!cancellationToken.IsCancellationRequested)
        {
            // Listening ended by itself: an error.
            await listener.Completion.ConfigureAwait(false);
            return;
        }

        using var deadline = new CancellationTokenSource(Protocol.TimeLimit.ForTimer(drainTimeout));
        await listener.DrainAsync(deadline.Token).ConfigureAwait(false);
    }

    /// <summary>Serves one connection over any duplex stream. It completes, or throws, once the connection has closed, its session
    /// handlers have returned and the principals' <see cref="SshPrincipal.State"/> is disposed, so a handler that ignores its
    /// cancellation delays it. The stream is disposed with the connection. The connection limits and
    /// <see cref="SshServerSettings.AdmitConnection"/> apply: a connection they refuse is closed at once, and this returns normally.</summary>
    /// <exception cref="SshException">The connection ended in an error; a client that disconnects normally is not one.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled, which disconnects.</exception>
    public static Task ServeAsync(Stream transport, SshServerSettings settings, EndPoint? remoteEndPoint = null, CancellationToken cancellationToken = default) =>
        ServeAsync(transport, settings, remoteEndPoint, null, CancellationToken.None, cancellationToken);

    /// <summary>As the shorter overload, for a host that owns the listening socket and has a shutdown of its own.</summary>
    /// <param name="transport">The connection; it is disposed with the SSH connection.</param>
    /// <param name="settings">The server.</param>
    /// <param name="remoteEndPoint">The client's address, for address rules, admission and audit; null when unknown.</param>
    /// <param name="localEndPoint">The address the client connected to, which session handlers see; null when unknown.</param>
    /// <param name="drainToken">Cancelling it drains the connection as <see cref="SshServerListener.DrainAsync"/> does: no new session
    /// or forward starts, and it is disconnected once no program is running, at once when idle. It may end normally or with an
    /// <see cref="SshException"/>.</param>
    /// <param name="cancellationToken">Cancelling it disconnects at once.</param>
    /// <exception cref="SshException">The connection ended in an error; a client that disconnects normally is not one.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public static async Task ServeAsync(Stream transport, SshServerSettings settings, EndPoint? remoteEndPoint, EndPoint? localEndPoint,
        CancellationToken drainToken, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(settings);
        ThrowInBrowser();
        remoteEndPoint = SshServerListener.Unmapped(remoteEndPoint);
        SshServerState state = StateOf(settings);
        if (state.TryAdmit(out string? refusal, remoteEndPoint) is not { } admission)
        {
            state.Audit(new SshRefusalAudit(state.Time.GetUtcNow(), ServerConnection.NewId(), remoteEndPoint, null, "connection", refusal!));
            await transport.DisposeAsync().ConfigureAwait(false);
            return;
        }

        var connection = new ServerConnection(state, admission, remoteEndPoint) { LocalEndPoint = SshServerListener.Unmapped(localEndPoint) };
        try
        {
            using (admission)
            using (drainToken.UnsafeRegister(static c => ((ServerConnection)c!).Drain(), connection))
            {
                await connection.RunAsync(transport, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (SshDisconnectedException e) when (e is { ByPeer: true, Reason: SshDisconnectReason.ByApplication })
        {
        }
        finally
        {
            // The connection's place is free by now; what it started may still be ending.
            await connection.Released.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static SshServerState StateOf(SshServerSettings settings) => States.GetValue(settings, static s => new SshServerState(s));

    private static void ThrowInBrowser()
    {
        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("The SSH server does not run in a browser.");
        }
    }
}
