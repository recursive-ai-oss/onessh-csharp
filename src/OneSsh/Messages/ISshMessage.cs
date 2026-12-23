using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>An SSH message payload. Each message type also has a static <c>Read(ReadOnlySpan&lt;byte&gt;)</c> that decodes a whole payload
/// (the message number first) and raises <see cref="SshProtocolException"/> for truncated, oversized, malformed or trailing data.</summary>
public interface ISshMessage
{
    /// <summary>The message number.</summary>
    SshMessageNumber Number { get; }

    /// <summary>Appends the payload, message number first.</summary>
    void Write(SshWriter writer);
}
