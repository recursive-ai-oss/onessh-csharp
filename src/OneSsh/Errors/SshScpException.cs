namespace RecursiveAI.OneSsh;

/// <summary>A file transfer failed: the server reported an error, sent something that was refused, or broke off. The transfer is
/// not complete.</summary>
/// <remarks>The message may quote text from the server, which is untrusted; control characters in it are replaced.</remarks>
public sealed class SshScpException : SshException
{
    /// <summary>Creates the exception.</summary>
    public SshScpException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}
