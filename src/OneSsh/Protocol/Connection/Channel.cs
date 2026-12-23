using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Connection;

internal enum ChannelState
{
    /// <summary>We sent the open and await the answer.</summary>
    Opening,

    /// <summary>The peer's open waits for the application.</summary>
    Offered,

    /// <summary>Confirmed by both ends.</summary>
    Open,
}

/// <summary>The exec, shell or subsystem of a session channel; RFC 4254 §6.5 lets one succeed.</summary>
internal enum ProgramState
{
    None,
    Pending,
    Started,
}

internal enum X11Grant
{
    None,

    /// <summary>One connection, not used yet (RFC 4254 §6.3.1).</summary>
    Single,

    Any,
}

/// <summary>A request from the peer that waits for its reply. Replies go out in the order requests arrived (RFC 4254 §4, §5.4), so
/// a decided one waits behind an undecided one.</summary>
internal sealed class InboundRequest(bool program = false, bool wantReply = true, bool closesOnFailure = false)
{
    public bool IsProgram { get; } = program;

    /// <summary>False for a refused request that asked for no reply: it is queued only so that the close it causes keeps its
    /// place behind earlier replies.</summary>
    public bool WantReply { get; } = wantReply;

    /// <summary>A shell or command on a session with no program: refusing it closes the channel.</summary>
    public bool ClosesOnFailure { get; } = closesOnFailure;

    public bool? Success { get; set; }
}

internal sealed class Channel(uint id, ChannelState state, ChannelOpenData data)
{
    public uint Id { get; } = id;

    public ChannelOpenData Data { get; } = data;

    public ChannelState State { get; set; } = state;

    public uint RemoteId { get; set; }

    public uint RemoteWindow { get; set; }

    public uint RemoteMaxPacket { get; set; }

    /// <summary>Bytes the peer may still send.</summary>
    public long LocalWindow { get; set; }

    /// <summary>Bytes received that the application has not consumed.</summary>
    public long Unconsumed { get; set; }

    /// <summary>The window this channel is topped up to; it grows while the channel is in use.</summary>
    public long WindowTarget { get; set; }

    public bool EofSent { get; set; }

    public bool EofReceived { get; set; }

    public bool CloseSent { get; set; }

    /// <summary>Closed by the application before the peer confirmed the open.</summary>
    public bool CloseRequested { get; set; }

    /// <summary>A send was cut short by the peer's window.</summary>
    public bool WaitingForWindow { get; set; }

    public ChannelWindowAvailable? WindowEvent { get; set; }

    /// <summary>Data events not yet wholly consumed, oldest first.</summary>
    public Queue<ChannelDataReceived> Delivered { get; } = new();

    /// <summary>Bytes of the oldest of them already consumed.</summary>
    public int HeadConsumed { get; set; }

    public Queue<InboundRequest> Inbound { get; } = new();

    /// <summary>Requests we sent that await a reply.</summary>
    public Queue<ChannelRequest> Outbound { get; } = new();

    public ProgramState Program { get; set; }

    /// <summary>Server: a refused shell or command will close the channel, so later requests are dropped.</summary>
    public bool Doomed { get; set; }

    public bool HasPty { get; set; }

    // Client: what is typed here leaves at a fixed pace.
    public bool Paced { get; set; }

    // Typed and waiting for the next interval. Already counted against the peer's window.
    public byte[]? Held { get; set; }

    public int HeldCount { get; set; }

    public bool HasX11 { get; set; }

    public X11Grant X11 { get; set; }

    public bool Agent { get; set; }

    public int EnvironmentCount { get; set; }

    public int EnvironmentLength { get; set; }

    // ChannelTimeout: zero is no limit.
    public TimeSpan IdleTimeout { get; set; }

    public string TimeoutType { get; set; } = "";

    public TimeSpan LastActive { get; set; }

    public bool IsSession => Data is SessionOpenData;
}
