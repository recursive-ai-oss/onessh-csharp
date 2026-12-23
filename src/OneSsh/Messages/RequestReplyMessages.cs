using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>SSH_MSG_REQUEST_SUCCESS (RFC 4254 §4). What the data means depends on the request answered: the bound port for
/// <c>tcpip-forward</c> with port zero (a <c>uint32</c>), or the signatures for <c>hostkeys-prove-00@openssh.com</c>.</summary>
/// <param name="ResponseData">The request-specific bytes, often empty.</param>
public sealed record RequestSuccessMessage(ReadOnlyMemory<byte> ResponseData) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.RequestSuccess;

    /// <summary>Decodes a payload.</summary>
    public static RequestSuccessMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.RequestSuccess, static (ref SshReader r) => new RequestSuccessMessage(r.ReadRest()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteRaw(ResponseData.Span);
    }
}

/// <summary>SSH_MSG_REQUEST_FAILURE (RFC 4254 §4).</summary>
public sealed record RequestFailureMessage : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.RequestFailure;

    /// <summary>Decodes a payload.</summary>
    public static RequestFailureMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.RequestFailure, static (ref SshReader _) => new RequestFailureMessage());

    /// <inheritdoc/>
    public void Write(SshWriter writer) => writer.WriteNumber(Number);
}
