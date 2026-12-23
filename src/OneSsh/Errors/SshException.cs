using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh;

/// <summary>The base of every exception this library raises for SSH failures. Argument errors, cancellation and plain I/O errors keep their
/// usual .NET types. <see cref="Exception.Message"/> holds no control or formatting characters, so it can be shown or logged;
/// properties documented as the peer's text keep it as it was sent.</summary>
public abstract class SshException : Exception
{
    private protected SshException(string message, Exception? innerException = null)
        : base(ServerText.Clean(message), innerException)
    {
    }
}

/// <summary>The peer sent data that is malformed, out of order or over a limit. The connection is closed with <see cref="Reason"/>.</summary>
public sealed class SshProtocolException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshProtocolException(SshDisconnectReason reason, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Reason = reason;
    }

    /// <summary>The disconnect reason code that goes to the peer.</summary>
    public SshDisconnectReason Reason { get; }
}

/// <summary>The connection ended: the peer disconnected, the transport closed, or a keepalive or grace deadline passed.</summary>
public sealed class SshDisconnectedException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshDisconnectedException(SshDisconnectReason reason, string description, bool byPeer, Exception? innerException = null)
        : base($"SSH connection closed {(byPeer ? "by the peer" : "locally")} ({reason}): {description}", innerException)
    {
        Reason = reason;
        Description = description;
        ByPeer = byPeer;
    }

    /// <summary>The reason code.</summary>
    public SshDisconnectReason Reason { get; }

    /// <summary>The description sent or received. Text from the peer is untrusted.</summary>
    public string Description { get; }

    /// <summary>True when the peer closed the connection.</summary>
    public bool ByPeer { get; }
}
