namespace RecursiveAI.OneSsh;

/// <summary>Authentication failed: no method the client could try was accepted.</summary>
public sealed class SshAuthenticationException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshAuthenticationException(string userName, IReadOnlyList<string> methodsTried, IReadOnlyList<string> methodsAllowed)
        : this(userName, methodsTried, methodsAllowed, hint: null)
    {
    }

    internal SshAuthenticationException(string userName, IReadOnlyList<string> methodsTried, IReadOnlyList<string> methodsAllowed, string? hint)
        : base(hint is null ? Describe(userName, methodsTried, methodsAllowed) : $"{Describe(userName, methodsTried, methodsAllowed)} {hint}")
    {
        Hint = hint;
        UserName = userName;
        MethodsTried = methodsTried;
        MethodsAllowed = methodsAllowed;
    }

    /// <summary>What the message adds about credentials that were left out.</summary>
    internal string? Hint { get; }

    /// <summary>The user name sent.</summary>
    public string UserName { get; }

    /// <summary>The methods tried, in order.</summary>
    public IReadOnlyList<string> MethodsTried { get; }

    /// <summary>The methods the server last said can continue.</summary>
    public IReadOnlyList<string> MethodsAllowed { get; }

    private static string Describe(string userName, IReadOnlyList<string> tried, IReadOnlyList<string> allowed)
    {
        ArgumentNullException.ThrowIfNull(tried);
        ArgumentNullException.ThrowIfNull(allowed);
        return $"Authentication failed for user '{userName}'. Tried: {(tried.Count == 0 ? "nothing" : string.Join(",", tried))}. "
            + $"The server allows: {string.Join(",", allowed)}. Add a credential of an allowed method.";
    }
}

/// <summary>A command's output was larger than a call that holds it in memory accepts.</summary>
public sealed class SshOutputLimitException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshOutputLimitException(long limit)
        : base($"The command's output is over the limit of {limit.ToString(System.Globalization.CultureInfo.InvariantCulture)} bytes. Read it as a stream with ExecuteAsync, or raise the limit.")
    {
        Limit = limit;
    }

    /// <summary>The limit passed, in bytes.</summary>
    public long Limit { get; }
}

/// <summary>The peer refused to open a channel.</summary>
public sealed class SshChannelOpenException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshChannelOpenException(string channelType, SshChannelOpenFailureReason reason, string description)
        : base($"Opening a '{channelType}' channel failed ({reason}): {description}")
    {
        ChannelType = channelType;
        Reason = reason;
        Description = description;
    }

    /// <summary>The channel type asked for.</summary>
    public string ChannelType { get; }

    /// <summary>The reason code.</summary>
    public SshChannelOpenFailureReason Reason { get; }

    /// <summary>The peer's description. Untrusted text.</summary>
    public string Description { get; }
}

/// <summary>A jump host could not be connected and logged in to, or could not open the connection onward.
/// <see cref="Exception.InnerException"/> says why, with its own type: a host key, authentication, channel open (with the reason
/// code), socket or time-out error.</summary>
public sealed class SshJumpHostException : SshException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="hop">The jump host's position in the chain, 1 for the first.</param>
    /// <param name="host">Its name.</param>
    /// <param name="port">Its port.</param>
    /// <param name="innerException">Why it failed.</param>
    public SshJumpHostException(int hop, string host, int port, Exception innerException)
        : this(hop, host, port, "failed", innerException)
    {
    }

    internal SshJumpHostException(int hop, string host, int port, string what, Exception innerException)
        : base($"Jump host {hop.ToString(System.Globalization.CultureInfo.InvariantCulture)} ({host}:{port.ToString(System.Globalization.CultureInfo.InvariantCulture)}) {what}: {innerException?.Message}", innerException)
    {
        Hop = hop;
        Host = host;
        Port = port;
    }

    /// <summary>The position in the chain, 1 for the first.</summary>
    public int Hop { get; }

    /// <summary>The jump host's name.</summary>
    public string Host { get; }

    /// <summary>The jump host's port.</summary>
    public int Port { get; }
}

/// <summary>The peer refused a request such as <c>exec</c>, <c>subsystem</c>, <c>pty-req</c> or a port forward.</summary>
public sealed class SshRequestRefusedException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshRequestRefusedException(string requestType)
        : base($"The peer refused the '{requestType}' request. The server's policy may not allow it.")
    {
        RequestType = requestType;
    }

    /// <summary>The request refused.</summary>
    public string RequestType { get; }
}

/// <summary>A remote command did not succeed, raised only by <see cref="SshResult.EnsureSuccess"/>.</summary>
public sealed class SshExitException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshExitException(SshResult result)
        : base(Describe(result))
    {
        Result = result;
    }

    /// <summary>The command's result.</summary>
    public SshResult Result { get; }

    private static string Describe(SshResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return result switch
        {
            { ExitSignal: { } signal } => $"The remote command was ended by signal {signal}.",
            { ExitStatus: { } status } => $"The remote command exited with status {status.ToString(System.Globalization.CultureInfo.InvariantCulture)}.",
            _ => "The channel closed without an exit status or signal, so the result of the remote command is unknown.",
        };
    }
}

/// <summary>A channel was closed because it carried nothing for longer than a configured
/// <see cref="SshChannelTimeout"/>. The connection stays open.</summary>
public sealed class SshChannelTimeoutException : SshException
{
    internal SshChannelTimeoutException(string channelType, TimeSpan idle)
        : base($"The {channelType} channel was closed after {idle.TotalSeconds:0} seconds without data (ChannelTimeout); raise or remove that limit.")
    {
        ChannelType = channelType;
        Idle = idle;
    }

    /// <summary>The type that was matched, as <see cref="SshChannelTimeout.ChannelType"/> names them.</summary>
    public string ChannelType { get; }

    /// <summary>The limit that passed.</summary>
    public TimeSpan Idle { get; }
}
