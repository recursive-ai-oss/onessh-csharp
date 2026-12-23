using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>The type-specific part of a channel open.</summary>
public abstract record ChannelOpenData
{
    private protected ChannelOpenData()
    {
    }

    /// <summary>The channel type name.</summary>
    public abstract string ChannelType { get; }

    internal abstract void WriteFields(SshWriter writer);
}

/// <summary>A session channel (RFC 4254 §6.1).</summary>
public sealed record SessionOpenData : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "session";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>A connection the server is asked to make (RFC 4254 §7.2).</summary>
/// <param name="Address">The address the connection arrived on (forwarded) or to connect to (direct).</param>
/// <param name="Port">The port.</param>
/// <param name="OriginatorAddress">Where the connection came from.</param>
/// <param name="OriginatorPort">The originating port.</param>
public sealed record DirectTcpipOpenData(string Address, uint Port, string OriginatorAddress, uint OriginatorPort) : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "direct-tcpip";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Address);
        writer.WriteUInt32(Port);
        writer.WriteUtf8(OriginatorAddress);
        writer.WriteUInt32(OriginatorPort);
    }
}

/// <summary>A connection that arrived on a forwarded port (RFC 4254 §7.2).</summary>
/// <param name="Address">The address the connection arrived on (forwarded) or to connect to (direct).</param>
/// <param name="Port">The port.</param>
/// <param name="OriginatorAddress">Where the connection came from.</param>
/// <param name="OriginatorPort">The originating port.</param>
public sealed record ForwardedTcpipOpenData(string Address, uint Port, string OriginatorAddress, uint OriginatorPort) : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "forwarded-tcpip";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Address);
        writer.WriteUInt32(Port);
        writer.WriteUtf8(OriginatorAddress);
        writer.WriteUInt32(OriginatorPort);
    }
}

/// <summary>A forwarded X11 connection (RFC 4254 §6.3.2).</summary>
/// <param name="OriginatorAddress">Where the X11 client connected from.</param>
/// <param name="OriginatorPort">The originating port.</param>
public sealed record X11OpenData(string OriginatorAddress, uint OriginatorPort) : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "x11";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(OriginatorAddress);
        writer.WriteUInt32(OriginatorPort);
    }
}

/// <summary>A forwarded agent connection.</summary>
public sealed record AuthAgentOpenData : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "auth-agent@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>A Unix socket connection the server is asked to make (<c>PROTOCOL</c> §2.4).</summary>
/// <param name="SocketPath">The Unix socket to connect to.</param>
/// <param name="Reserved">Reserved, empty.</param>
/// <param name="ReservedNumber">Reserved, zero.</param>
public sealed record DirectStreamLocalOpenData(string SocketPath, string Reserved, uint ReservedNumber) : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "direct-streamlocal@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(SocketPath);
        writer.WriteUtf8(Reserved);
        writer.WriteUInt32(ReservedNumber);
    }
}

/// <summary>A connection that arrived on a forwarded Unix socket (<c>PROTOCOL</c> §2.4).</summary>
/// <param name="SocketPath">The forwarded Unix socket.</param>
/// <param name="Reserved">Reserved, empty.</param>
public sealed record ForwardedStreamLocalOpenData(string SocketPath, string Reserved) : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => "forwarded-streamlocal@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(SocketPath);
        writer.WriteUtf8(Reserved);
    }
}

/// <summary>A channel type this library does not implement.</summary>
/// <param name="Name">The name received.</param>
/// <param name="Data">The unparsed fields.</param>
public sealed record UnknownChannelOpenData(string Name, ReadOnlyMemory<byte> Data) : ChannelOpenData
{
    /// <inheritdoc/>
    public override string ChannelType => Name;

    internal override void WriteFields(SshWriter writer) => writer.WriteRaw(Data.Span);
}

/// <summary>SSH_MSG_CHANNEL_OPEN (RFC 4254 §5.1).</summary>
/// <param name="SenderChannel">The sender's channel number.</param>
/// <param name="InitialWindowSize">Bytes the peer may send before a window adjust.</param>
/// <param name="MaximumPacketSize">The largest data payload the sender accepts.</param>
/// <param name="Data">The channel type and its fields.</param>
public sealed record ChannelOpenMessage(uint SenderChannel, uint InitialWindowSize, uint MaximumPacketSize, ChannelOpenData Data) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelOpen;

    /// <summary>Decodes a payload.</summary>
    public static ChannelOpenMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelOpen,
        static (ref SshReader r) =>
        {
            string type = r.ReadAscii();
            uint sender = r.ReadUInt32();
            uint window = r.ReadUInt32();
            uint packet = r.ReadUInt32();
            return new ChannelOpenMessage(sender, window, packet, ReadFields(type, ref r));
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Data.ChannelType);
        writer.WriteUInt32(SenderChannel);
        writer.WriteUInt32(InitialWindowSize);
        writer.WriteUInt32(MaximumPacketSize);
        Data.WriteFields(writer);
    }

    private static ChannelOpenData ReadFields(string name, ref SshReader r) => name switch
    {
        "session" => new SessionOpenData(),
        "direct-tcpip" => new DirectTcpipOpenData(r.ReadUtf8(), r.ReadPort(), r.ReadUtf8(), r.ReadPort()),
        "forwarded-tcpip" => new ForwardedTcpipOpenData(r.ReadUtf8(), r.ReadPort(), r.ReadUtf8(), r.ReadPort()),
        "x11" => new X11OpenData(r.ReadUtf8(), r.ReadPort()),
        "auth-agent@openssh.com" => new AuthAgentOpenData(),
        "direct-streamlocal@openssh.com" => new DirectStreamLocalOpenData(r.ReadUtf8(), r.ReadUtf8(), r.ReadUInt32()),
        "forwarded-streamlocal@openssh.com" => new ForwardedStreamLocalOpenData(r.ReadUtf8(), r.ReadUtf8()),
        _ => new UnknownChannelOpenData(name, r.ReadRest()),
    };
}
