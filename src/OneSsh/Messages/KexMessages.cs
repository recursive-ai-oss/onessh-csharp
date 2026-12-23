using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>SSH_MSG_KEXINIT (RFC 4253 §7.1). The whole payload also goes into the exchange hash, so keep the bytes received.</summary>
public sealed record KexInitMessage : ISshMessage
{
    /// <summary>The length of the random cookie.</summary>
    public const int CookieLength = 16;

    /// <summary>16 random bytes.</summary>
    public required ReadOnlyMemory<byte> Cookie { get; init; }

    /// <summary>Key exchange methods, preferred first, including markers such as <c>ext-info-c</c> and strict-KEX.</summary>
    public required IReadOnlyList<string> KeyExchangeAlgorithms { get; init; }

    /// <summary>Host key algorithms.</summary>
    public required IReadOnlyList<string> ServerHostKeyAlgorithms { get; init; }

    /// <summary>Ciphers, client to server.</summary>
    public required IReadOnlyList<string> EncryptionClientToServer { get; init; }

    /// <summary>Ciphers, server to client.</summary>
    public required IReadOnlyList<string> EncryptionServerToClient { get; init; }

    /// <summary>MACs, client to server.</summary>
    public required IReadOnlyList<string> MacClientToServer { get; init; }

    /// <summary>MACs, server to client.</summary>
    public required IReadOnlyList<string> MacServerToClient { get; init; }

    /// <summary>Compression, client to server.</summary>
    public required IReadOnlyList<string> CompressionClientToServer { get; init; }

    /// <summary>Compression, server to client.</summary>
    public required IReadOnlyList<string> CompressionServerToClient { get; init; }

    /// <summary>Languages, client to server; normally empty.</summary>
    public IReadOnlyList<string> LanguagesClientToServer { get; init; } = [];

    /// <summary>Languages, server to client; normally empty.</summary>
    public IReadOnlyList<string> LanguagesServerToClient { get; init; } = [];

    /// <summary>True when a guessed key exchange packet follows.</summary>
    public bool FirstKexPacketFollows { get; init; }

    /// <summary>Reserved, zero.</summary>
    public uint Reserved { get; init; }

    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexInit;

    /// <summary>Decodes a payload.</summary>
    public static KexInitMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexInit,
        static (ref SshReader r) =>
        {
            var cookie = new byte[CookieLength];
            for (int i = 0; i < cookie.Length; i++)
            {
                cookie[i] = r.ReadByte();
            }

            return new KexInitMessage
            {
                Cookie = cookie,
                KeyExchangeAlgorithms = r.ReadNameList(),
                ServerHostKeyAlgorithms = r.ReadNameList(),
                EncryptionClientToServer = r.ReadNameList(),
                EncryptionServerToClient = r.ReadNameList(),
                MacClientToServer = r.ReadNameList(),
                MacServerToClient = r.ReadNameList(),
                CompressionClientToServer = r.ReadNameList(),
                CompressionServerToClient = r.ReadNameList(),
                LanguagesClientToServer = r.ReadNameList(),
                LanguagesServerToClient = r.ReadNameList(),
                FirstKexPacketFollows = r.ReadBoolean(),
                Reserved = r.ReadUInt32(),
            };
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        if (Cookie.Length != CookieLength)
        {
            throw new InvalidOperationException("The KEXINIT cookie must be 16 bytes.");
        }

        writer.WriteNumber(Number);
        writer.WriteRaw(Cookie.Span);
        writer.WriteNameList(KeyExchangeAlgorithms);
        writer.WriteNameList(ServerHostKeyAlgorithms);
        writer.WriteNameList(EncryptionClientToServer);
        writer.WriteNameList(EncryptionServerToClient);
        writer.WriteNameList(MacClientToServer);
        writer.WriteNameList(MacServerToClient);
        writer.WriteNameList(CompressionClientToServer);
        writer.WriteNameList(CompressionServerToClient);
        writer.WriteNameList(LanguagesClientToServer);
        writer.WriteNameList(LanguagesServerToClient);
        writer.WriteBoolean(FirstKexPacketFollows);
        writer.WriteUInt32(Reserved);
    }
}

/// <summary>SSH_MSG_NEWKEYS (RFC 4253 §7.3).</summary>
public sealed record NewKeysMessage : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.NewKeys;

    /// <summary>Decodes a payload.</summary>
    public static NewKeysMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.NewKeys, static (ref SshReader _) => new NewKeysMessage());

    /// <inheritdoc/>
    public void Write(SshWriter writer) => writer.WriteNumber(Number);
}

/// <summary>SSH_MSG_KEX_ECDH_INIT (RFC 5656 §4, RFC 8731). The hybrid post-quantum methods (<c>mlkem768x25519-sha256</c>,
/// <c>sntrup761x25519-sha512</c>, the NIST-curve ML-KEM hybrids) use the same layout, with C_INIT as the string.</summary>
/// <param name="ClientPublicKey">Q_C or C_INIT.</param>
public sealed record KexEcdhInitMessage(ReadOnlyMemory<byte> ClientPublicKey) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexEcdhInit;

    /// <summary>Decodes a payload.</summary>
    public static KexEcdhInitMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.KexEcdhInit, static (ref SshReader r) => new KexEcdhInitMessage(r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(ClientPublicKey.Span);
    }
}

/// <summary>SSH_MSG_KEX_ECDH_REPLY (RFC 5656 §4), also the hybrid reply.</summary>
/// <param name="HostKey">K_S, the server's public host key or certificate blob.</param>
/// <param name="ServerPublicKey">Q_S or S_REPLY.</param>
/// <param name="Signature">The host key's signature over the exchange hash.</param>
public sealed record KexEcdhReplyMessage(ReadOnlyMemory<byte> HostKey, ReadOnlyMemory<byte> ServerPublicKey, ReadOnlyMemory<byte> Signature) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexEcdhReply;

    /// <summary>Decodes a payload.</summary>
    public static KexEcdhReplyMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexEcdhReply,
        static (ref SshReader r) => new KexEcdhReplyMessage(r.ReadBytes(), r.ReadBytes(), r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(HostKey.Span);
        writer.WriteString(ServerPublicKey.Span);
        writer.WriteString(Signature.Span);
    }
}

/// <summary>SSH_MSG_KEXDH_INIT (RFC 4253 §8).</summary>
/// <param name="E">The magnitude of e, without a leading zero.</param>
public sealed record KexDhInitMessage(ReadOnlyMemory<byte> E) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhInit;

    /// <summary>Decodes a payload.</summary>
    public static KexDhInitMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.KexDhInit, static (ref SshReader r) => new KexDhInitMessage(r.ReadMpint().ToArray()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteMpint(E.Span);
    }
}

/// <summary>SSH_MSG_KEXDH_REPLY (RFC 4253 §8).</summary>
/// <param name="HostKey">K_S.</param>
/// <param name="F">The magnitude of f.</param>
/// <param name="Signature">The signature over the exchange hash.</param>
public sealed record KexDhReplyMessage(ReadOnlyMemory<byte> HostKey, ReadOnlyMemory<byte> F, ReadOnlyMemory<byte> Signature) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhReply;

    /// <summary>Decodes a payload.</summary>
    public static KexDhReplyMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexDhReply,
        static (ref SshReader r) => new KexDhReplyMessage(r.ReadBytes(), r.ReadMpint().ToArray(), r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(HostKey.Span);
        writer.WriteMpint(F.Span);
        writer.WriteString(Signature.Span);
    }
}

/// <summary>SSH_MSG_KEX_DH_GEX_REQUEST (RFC 4419 §3).</summary>
/// <param name="Minimum">The smallest acceptable modulus, in bits.</param>
/// <param name="Preferred">The preferred size.</param>
/// <param name="Maximum">The largest acceptable size.</param>
public sealed record KexDhGexRequestMessage(uint Minimum, uint Preferred, uint Maximum) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhGexRequest;

    /// <summary>Decodes a payload.</summary>
    public static KexDhGexRequestMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexDhGexRequest,
        static (ref SshReader r) => new KexDhGexRequestMessage(r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(Minimum);
        writer.WriteUInt32(Preferred);
        writer.WriteUInt32(Maximum);
    }
}

/// <summary>SSH_MSG_KEX_DH_GEX_REQUEST_OLD (RFC 4419 §5), sent by old clients.</summary>
/// <param name="Preferred">The preferred modulus size, in bits.</param>
public sealed record KexDhGexRequestOldMessage(uint Preferred) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhGexRequestOld;

    /// <summary>Decodes a payload.</summary>
    public static KexDhGexRequestOldMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexDhGexRequestOld,
        static (ref SshReader r) => new KexDhGexRequestOldMessage(r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(Preferred);
    }
}

/// <summary>SSH_MSG_KEX_DH_GEX_GROUP (RFC 4419 §3).</summary>
/// <param name="Prime">The magnitude of p.</param>
/// <param name="Generator">The magnitude of g.</param>
public sealed record KexDhGexGroupMessage(ReadOnlyMemory<byte> Prime, ReadOnlyMemory<byte> Generator) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhGexGroup;

    /// <summary>Decodes a payload.</summary>
    public static KexDhGexGroupMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexDhGexGroup,
        static (ref SshReader r) => new KexDhGexGroupMessage(r.ReadMpint().ToArray(), r.ReadMpint().ToArray()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteMpint(Prime.Span);
        writer.WriteMpint(Generator.Span);
    }
}

/// <summary>SSH_MSG_KEX_DH_GEX_INIT (RFC 4419 §3).</summary>
/// <param name="E">The magnitude of e.</param>
public sealed record KexDhGexInitMessage(ReadOnlyMemory<byte> E) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhGexInit;

    /// <summary>Decodes a payload.</summary>
    public static KexDhGexInitMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.KexDhGexInit, static (ref SshReader r) => new KexDhGexInitMessage(r.ReadMpint().ToArray()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteMpint(E.Span);
    }
}

/// <summary>SSH_MSG_KEX_DH_GEX_REPLY (RFC 4419 §3).</summary>
/// <param name="HostKey">K_S.</param>
/// <param name="F">The magnitude of f.</param>
/// <param name="Signature">The signature over the exchange hash.</param>
public sealed record KexDhGexReplyMessage(ReadOnlyMemory<byte> HostKey, ReadOnlyMemory<byte> F, ReadOnlyMemory<byte> Signature) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.KexDhGexReply;

    /// <summary>Decodes a payload.</summary>
    public static KexDhGexReplyMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.KexDhGexReply,
        static (ref SshReader r) => new KexDhGexReplyMessage(r.ReadBytes(), r.ReadMpint().ToArray(), r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(HostKey.Span);
        writer.WriteMpint(F.Span);
        writer.WriteString(Signature.Span);
    }
}
