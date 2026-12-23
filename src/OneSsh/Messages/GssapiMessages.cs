using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>SSH_MSG_USERAUTH_GSSAPI_RESPONSE (RFC 4462 §3.3).</summary>
/// <param name="Mechanism">The DER-encoded object identifier the server chose.</param>
public sealed record UserAuthGssapiResponseMessage(ReadOnlyMemory<byte> Mechanism) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthGssapiResponse;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthGssapiResponseMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthGssapiResponse,
        static (ref SshReader r) => new UserAuthGssapiResponseMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Mechanism.Span);
    }
}

/// <summary>SSH_MSG_USERAUTH_GSSAPI_TOKEN (RFC 4462 §3.4).</summary>
/// <param name="Token">The GSS-API token.</param>
public sealed record UserAuthGssapiTokenMessage(ReadOnlyMemory<byte> Token) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthGssapiToken;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthGssapiTokenMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthGssapiToken,
        static (ref SshReader r) => new UserAuthGssapiTokenMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Token.Span);
    }
}

/// <summary>SSH_MSG_USERAUTH_GSSAPI_EXCHANGE_COMPLETE (RFC 4462 §3.5).</summary>
public sealed record UserAuthGssapiExchangeCompleteMessage : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthGssapiExchangeComplete;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthGssapiExchangeCompleteMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthGssapiExchangeComplete,
        static (ref SshReader _) => new UserAuthGssapiExchangeCompleteMessage());

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
    }
}

/// <summary>SSH_MSG_USERAUTH_GSSAPI_ERROR (RFC 4462 §3.8).</summary>
/// <param name="MajorStatus">GSS-API major status.</param>
/// <param name="MinorStatus">GSS-API minor status.</param>
/// <param name="Message">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">Usually empty.</param>
public sealed record UserAuthGssapiErrorMessage(uint MajorStatus, uint MinorStatus, string Message, string LanguageTag) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthGssapiError;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthGssapiErrorMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthGssapiError,
        static (ref SshReader r) => new UserAuthGssapiErrorMessage(r.ReadUInt32(), r.ReadUInt32(), r.ReadText(), r.ReadText()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(MajorStatus);
        writer.WriteUInt32(MinorStatus);
        writer.WriteUtf8(Message);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>SSH_MSG_USERAUTH_GSSAPI_ERRTOK (RFC 4462 §3.9).</summary>
/// <param name="Token">The error token.</param>
public sealed record UserAuthGssapiErrorTokenMessage(ReadOnlyMemory<byte> Token) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthGssapiErrorToken;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthGssapiErrorTokenMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthGssapiErrorToken,
        static (ref SshReader r) => new UserAuthGssapiErrorTokenMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Token.Span);
    }
}

/// <summary>SSH_MSG_USERAUTH_GSSAPI_MIC (RFC 4462 §3.5).</summary>
/// <param name="Mic">The message integrity code.</param>
public sealed record UserAuthGssapiMicMessage(ReadOnlyMemory<byte> Mic) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthGssapiMic;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthGssapiMicMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthGssapiMic,
        static (ref SshReader r) => new UserAuthGssapiMicMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Mic.Span);
    }
}
