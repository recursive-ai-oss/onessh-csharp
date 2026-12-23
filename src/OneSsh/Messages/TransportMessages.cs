using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>SSH_MSG_DISCONNECT (RFC 4253 §11.1).</summary>
/// <param name="Reason">The reason code.</param>
/// <param name="Description">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">RFC 3066 tag, usually empty.</param>
public sealed record DisconnectMessage(SshDisconnectReason Reason, string Description, string LanguageTag = "") : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.Disconnect;

    /// <summary>Decodes a payload.</summary>
    public static DisconnectMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.Disconnect,
        static (ref SshReader r) => new DisconnectMessage((SshDisconnectReason)r.ReadUInt32(), r.ReadText(), r.ReadText()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32((uint)Reason);
        writer.WriteUtf8(Description);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>SSH_MSG_IGNORE (RFC 4253 §11.2).</summary>
/// <param name="Data">Arbitrary bytes.</param>
public sealed record IgnoreMessage(ReadOnlyMemory<byte> Data) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.Ignore;

    /// <summary>Decodes a payload.</summary>
    public static IgnoreMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.Ignore,
        static (ref SshReader r) => new IgnoreMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Data.Span);
    }
}

/// <summary>SSH_MSG_UNIMPLEMENTED (RFC 4253 §11.4).</summary>
/// <param name="SequenceNumber">The sequence number of the packet that was not understood.</param>
public sealed record UnimplementedMessage(uint SequenceNumber) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.Unimplemented;

    /// <summary>Decodes a payload.</summary>
    public static UnimplementedMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.Unimplemented,
        static (ref SshReader r) => new UnimplementedMessage(r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(SequenceNumber);
    }
}

/// <summary>SSH_MSG_DEBUG (RFC 4253 §11.3).</summary>
/// <param name="AlwaysDisplay">True when the message should be shown.</param>
/// <param name="Message">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">RFC 3066 tag, usually empty.</param>
public sealed record DebugMessage(bool AlwaysDisplay, string Message, string LanguageTag = "") : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.Debug;

    /// <summary>Decodes a payload.</summary>
    public static DebugMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.Debug,
        static (ref SshReader r) => new DebugMessage(r.ReadBoolean(), r.ReadText(), r.ReadText()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteBoolean(AlwaysDisplay);
        writer.WriteUtf8(Message);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>SSH_MSG_SERVICE_REQUEST (RFC 4253 §10).</summary>
/// <param name="ServiceName">For example <c>ssh-userauth</c>.</param>
public sealed record ServiceRequestMessage(string ServiceName) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ServiceRequest;

    /// <summary>Decodes a payload.</summary>
    public static ServiceRequestMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ServiceRequest,
        static (ref SshReader r) => new ServiceRequestMessage(r.ReadAscii()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(ServiceName);
    }
}

/// <summary>SSH_MSG_SERVICE_ACCEPT (RFC 4253 §10).</summary>
/// <param name="ServiceName">The service accepted.</param>
public sealed record ServiceAcceptMessage(string ServiceName) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ServiceAccept;

    /// <summary>Decodes a payload.</summary>
    public static ServiceAcceptMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ServiceAccept,
        static (ref SshReader r) => new ServiceAcceptMessage(r.ReadAscii()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(ServiceName);
    }
}

/// <summary>One extension in <see cref="ExtInfoMessage"/>.</summary>
/// <param name="Name">For example <c>server-sig-algs</c>.</param>
/// <param name="Value">The extension's value; its format depends on the name.</param>
public sealed record SshExtension(string Name, ReadOnlyMemory<byte> Value);

/// <summary>SSH_MSG_EXT_INFO (RFC 8308 §2.3).</summary>
/// <param name="Extensions">At most 64 extensions are accepted.</param>
public sealed record ExtInfoMessage(IReadOnlyList<SshExtension> Extensions) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ExtInfo;

    /// <summary>Decodes a payload.</summary>
    public static ExtInfoMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ExtInfo,
        static (ref SshReader r) =>
        {
            var extensions = new SshExtension[r.ReadCount(8)];
            for (int i = 0; i < extensions.Length; i++)
            {
                extensions[i] = new SshExtension(r.ReadAscii(), r.ReadBytes());
            }

            return new ExtInfoMessage(extensions);
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32((uint)Extensions.Count);
        foreach (SshExtension extension in Extensions)
        {
            writer.WriteString(extension.Name);
            writer.WriteString(extension.Value.Span);
        }
    }
}

/// <summary>SSH_MSG_NEWCOMPRESS (RFC 8308 §3.2).</summary>
public sealed record NewCompressMessage : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.NewCompress;

    /// <summary>Decodes a payload.</summary>
    public static NewCompressMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.NewCompress, static (ref SshReader _) => new NewCompressMessage());

    /// <inheritdoc/>
    public void Write(SshWriter writer) => writer.WriteNumber(Number);
}

/// <summary>SSH2_MSG_PING (<c>PROTOCOL</c> §1.8).</summary>
/// <param name="Data">Bytes the peer echoes.</param>
public sealed record PingMessage(ReadOnlyMemory<byte> Data) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.Ping;

    /// <summary>Decodes a payload.</summary>
    public static PingMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.Ping, static (ref SshReader r) => new PingMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Data.Span);
    }
}

/// <summary>SSH2_MSG_PONG (<c>PROTOCOL</c> §1.8).</summary>
/// <param name="Data">The bytes of the ping.</param>
public sealed record PongMessage(ReadOnlyMemory<byte> Data) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.Pong;

    /// <summary>Decodes a payload.</summary>
    public static PongMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.Pong, static (ref SshReader r) => new PongMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Data.Span);
    }
}
