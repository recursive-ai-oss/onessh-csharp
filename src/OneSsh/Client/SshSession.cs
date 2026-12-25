namespace RecursiveAI.OneSsh.Client;

/// <summary>How a remote session ended. Both null when the channel closed normally without the server reporting either.</summary>
/// <param name="Status">The exit status, or null when the server sent none.</param>
/// <param name="Signal">The signal name without SIG, or null.</param>
public readonly record struct SshExit(int? Status, string? Signal);

/// <summary>
/// A running command, shell or subsystem, with raw byte streams.
/// </summary>
/// <remarks>
/// <para>An output stream ends (a read returns 0) only when the server really sent end of file or closed the channel. If the
/// connection is lost, reads on <see cref="StandardOutput"/> and <see cref="StandardError"/>, writes to <see cref="StandardInput"/>
/// and <see cref="WaitForExitAsync"/> all throw <see cref="SshDisconnectedException"/>.</para>
/// <para>Cancelling the token of one stream or session operation cancels that operation only. Disposing the session closes its
/// channel and leaves the connection and its other sessions alone.</para>
/// </remarks>
public abstract class SshSession : IAsyncDisposable
{
    private protected SshSession()
    {
    }

    /// <summary>Writes go to the remote standard input, waiting for the server's window; disposing it sends end of file.</summary>
    public abstract Stream StandardInput { get; }

    /// <summary>Remote standard output. It shares one channel window with <see cref="StandardError"/>: unless
    /// <see cref="SshCommand.StandardErrorBufferLimit"/> is set, leaving standard error unread eventually stalls this stream, so
    /// read both concurrently. Unread output stops the server.</summary>
    public abstract Stream StandardOutput { get; }

    /// <summary>Remote standard error. It shares one channel window with <see cref="StandardOutput"/>: by default it is lossless,
    /// and leaving it unread eventually stalls standard output; <see cref="SshCommand.StandardErrorBufferLimit"/> trades loss
    /// for never stalling.</summary>
    public abstract Stream StandardError { get; }

    /// <summary>The names of the requested environment variables the server refused. Complete once the session is returned,
    /// because replies come in request order (RFC 4254 §5.4).</summary>
    public abstract IReadOnlyList<string> RefusedEnvironment { get; }

    /// <summary>True when this session asked for agent forwarding and the server accepted it, for this session or an earlier one
    /// of the connection (OpenSSH's server sets it up once and refuses later requests).</summary>
    public abstract bool IsAgentForwarded { get; }

    /// <summary>Whether the server took the X display this session asked to lend it (<see cref="SshX11Forwarding"/>). False when
    /// none was asked or the server refused; the session runs all the same.</summary>
    public abstract bool IsX11Forwarded { get; }

    /// <summary>True once standard error bytes have been dropped under <see cref="SshCommand.StandardErrorBufferLimit"/>.</summary>
    public abstract bool IsStandardErrorTruncated { get; }

    /// <summary>Waits for the channel to close and returns how the session ended.</summary>
    public abstract Task<SshExit> WaitForExitAsync(CancellationToken cancellationToken = default);

    /// <summary>Sends a signal, named without SIG.</summary>
    public abstract Task SignalAsync(string signal, CancellationToken cancellationToken = default);

    /// <summary>Tells the server the terminal size changed.</summary>
    public abstract Task ResizeAsync(int columns, int rows, CancellationToken cancellationToken = default);

    /// <summary>Sends a serial break (RFC 4335) and waits for the server's answer.</summary>
    /// <param name="length">How long, in whole milliseconds; zero (default) asks for the server's own default.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <exception cref="SshRequestRefusedException">The server did not perform it.</exception>
    public abstract Task BreakAsync(TimeSpan length = default, CancellationToken cancellationToken = default);

    /// <summary>Closes the channel.</summary>
    public abstract ValueTask DisposeAsync();
}

/// <summary>A port forward; disposing stops it.</summary>
public abstract class SshForward : IAsyncDisposable
{
    private protected SshForward()
    {
    }

    /// <summary>Where the forward listens, here or on the server: an <see cref="System.Net.IPEndPoint"/>, a
    /// <see cref="System.Net.DnsEndPoint"/> for a server's address given by name (<c>*</c> for all), or a
    /// <see cref="System.Net.Sockets.UnixDomainSocketEndPoint"/>.</summary>
    public abstract System.Net.EndPoint BoundEndPoint { get; }

    /// <summary>The port listened on, with the one chosen when zero was asked for; zero for a Unix socket.</summary>
    public abstract int BoundPort { get; }

    /// <summary>For a forward from a one-line <c>Forward*Async</c> call: the configuration's other forwardings that could not be
    /// set up on the connection it owns (<see cref="SshConnection.FailedForwardings"/>). Empty otherwise.</summary>
    public virtual IReadOnlyList<SshForwardingFailure> FailedForwardings => [];

    /// <summary>Completes when the forward stops; faults when the connection is lost (with what
    /// <see cref="SshConnection.Completion"/> faults with: an <see cref="SshException"/>, not always an
    /// <see cref="SshDisconnectedException"/>) or the listener fails.</summary>
    public abstract Task Completion { get; }

    /// <inheritdoc/>
    public abstract ValueTask DisposeAsync();
}
