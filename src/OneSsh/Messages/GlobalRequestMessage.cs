using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>The type-specific part of a global request.</summary>
public abstract record GlobalRequest
{
    private protected GlobalRequest()
    {
    }

    /// <summary>The request name.</summary>
    public abstract string RequestName { get; }

    internal abstract void WriteFields(SshWriter writer);
}

/// <summary>Asks for remote forwarding (RFC 4254 §7.1).</summary>
/// <param name="Address">The address to listen on.</param>
/// <param name="Port">The port; zero asks the server to choose.</param>
public sealed record TcpipForwardRequest(string Address, uint Port) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "tcpip-forward";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Address);
        writer.WriteUInt32(Port);
    }
}

/// <summary>Cancels remote forwarding (RFC 4254 §7.1).</summary>
/// <param name="Address">The address.</param>
/// <param name="Port">The port.</param>
public sealed record CancelTcpipForwardRequest(string Address, uint Port) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "cancel-tcpip-forward";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Address);
        writer.WriteUInt32(Port);
    }
}

/// <summary>Asks for Unix socket forwarding (<c>PROTOCOL</c> §2.4).</summary>
/// <param name="SocketPath">The socket to listen on.</param>
public sealed record StreamLocalForwardRequest(string SocketPath) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "streamlocal-forward@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(SocketPath);
    }
}

/// <summary>Cancels Unix socket forwarding (<c>PROTOCOL</c> §2.4).</summary>
/// <param name="SocketPath">The socket.</param>
public sealed record CancelStreamLocalForwardRequest(string SocketPath) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "cancel-streamlocal-forward@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(SocketPath);
    }
}

/// <summary>No further session channels will be opened (<c>PROTOCOL</c> §2.2).</summary>
public sealed record NoMoreSessionsRequest : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "no-more-sessions@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>A keepalive; any reply proves the peer is alive.</summary>
public sealed record KeepAliveRequest : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "keepalive@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>The server lists all its host keys (<c>PROTOCOL</c> §2.5).</summary>
/// <param name="HostKeys">Public key blobs, at most 64.</param>
public sealed record HostKeysRequest(IReadOnlyList<ReadOnlyMemory<byte>> HostKeys) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "hostkeys-00@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
        foreach (ReadOnlyMemory<byte> key in HostKeys)
        {
            writer.WriteString(key.Span);
        }
    }
}

/// <summary>Asks the server to prove it holds these host keys (<c>PROTOCOL</c> §2.5).</summary>
/// <param name="HostKeys">Public key blobs, at most 64.</param>
public sealed record HostKeysProveRequest(IReadOnlyList<ReadOnlyMemory<byte>> HostKeys) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => "hostkeys-prove-00@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
        foreach (ReadOnlyMemory<byte> key in HostKeys)
        {
            writer.WriteString(key.Span);
        }
    }
}

/// <summary>A request this library does not implement; it is answered with a failure.</summary>
/// <param name="Name">The name received.</param>
/// <param name="Data">The unparsed fields.</param>
public sealed record UnknownGlobalRequest(string Name, ReadOnlyMemory<byte> Data) : GlobalRequest
{
    /// <inheritdoc/>
    public override string RequestName => Name;

    internal override void WriteFields(SshWriter writer) => writer.WriteRaw(Data.Span);
}

/// <summary>SSH_MSG_GLOBAL_REQUEST (RFC 4254 §4).</summary>
/// <param name="WantReply">True when a reply is wanted.</param>
/// <param name="Request">The request name and its fields.</param>
public sealed record GlobalRequestMessage(bool WantReply, GlobalRequest Request) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.GlobalRequest;

    /// <summary>Decodes a payload.</summary>
    public static GlobalRequestMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.GlobalRequest,
        static (ref SshReader r) =>
        {
            string name = r.ReadAscii();
            bool wantReply = r.ReadBoolean();
            return new GlobalRequestMessage(wantReply, ReadFields(name, ref r));
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Request.RequestName);
        writer.WriteBoolean(WantReply);
        Request.WriteFields(writer);
    }

    private static GlobalRequest ReadFields(string name, ref SshReader r) => name switch
    {
        "tcpip-forward" => new TcpipForwardRequest(r.ReadUtf8(), r.ReadPort()),
        "cancel-tcpip-forward" => new CancelTcpipForwardRequest(r.ReadUtf8(), r.ReadPort()),
        "streamlocal-forward@openssh.com" => new StreamLocalForwardRequest(r.ReadUtf8()),
        "cancel-streamlocal-forward@openssh.com" => new CancelStreamLocalForwardRequest(r.ReadUtf8()),
        "no-more-sessions@openssh.com" => new NoMoreSessionsRequest(),
        "keepalive@openssh.com" => new KeepAliveRequest(),
        "hostkeys-00@openssh.com" => new HostKeysRequest(r.ReadStrings()),
        "hostkeys-prove-00@openssh.com" => new HostKeysProveRequest(r.ReadStrings()),
        _ => new UnknownGlobalRequest(name, r.ReadRest()),
    };
}
