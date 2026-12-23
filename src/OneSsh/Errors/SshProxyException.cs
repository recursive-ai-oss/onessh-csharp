namespace RecursiveAI.OneSsh;

/// <summary>A SOCKS or HTTP proxy refused, asked for a login it did not get, or answered with something else than its protocol.
/// </summary>
public sealed class SshProxyException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshProxyException(string message, int? replyCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        ReplyCode = replyCode;
    }

    /// <summary>The proxy's code: the SOCKS5 reply (RFC 1928 §6), the SOCKS4 reply or the HTTP status; null when it failed before
    /// giving one.</summary>
    public int? ReplyCode { get; }
}
