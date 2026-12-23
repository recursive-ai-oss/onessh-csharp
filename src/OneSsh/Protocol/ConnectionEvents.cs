using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>The peer asks to open a channel. A server engine only reports opens its policy allows. Answer with
/// <see cref="SshEngine.AcceptChannel"/> or <see cref="SshEngine.RejectChannel"/>.</summary>
public sealed class ChannelOpenRequested(uint channel, ChannelOpenData data) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;

    /// <summary>The channel type and its fields.</summary>
    public ChannelOpenData Data { get; } = data;
}

/// <summary>The peer confirmed a channel opened here.</summary>
public sealed class ChannelOpened(uint channel) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;
}

/// <summary>The peer refused a channel opened here; the channel does not exist.</summary>
public sealed class ChannelOpenFailed(uint channel, SshChannelOpenFailureReason reason, string description) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;

    /// <summary>The reason code.</summary>
    public SshChannelOpenFailureReason Reason { get; } = reason;

    /// <summary>Untrusted text.</summary>
    public string Description { get; } = description;
}

/// <summary>A channel request arrived. A server engine refuses requests its policy does not allow without reporting them; a
/// forced command replaces what was asked. Answer with <see cref="SshEngine.ReplyToChannelRequest"/> when
/// <see cref="WantReply"/> is true.</summary>
public sealed class ChannelRequestReceived(uint channel, ChannelRequest request, bool wantReply, ChannelRequest? replaced = null) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;

    /// <summary>The request.</summary>
    public ChannelRequest Request { get; } = request;

    /// <summary>What the client asked for, when a forced command replaced it; otherwise null.</summary>
    public ChannelRequest? Replaced { get; } = replaced;

    /// <summary>True when the peer waits for success or failure.</summary>
    public bool WantReply { get; } = wantReply;
}

/// <summary>The reply to a channel request sent with a reply wanted; replies arrive in request order.</summary>
public sealed class ChannelReplyReceived(uint channel, bool success) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;

    /// <summary>True for SSH_MSG_CHANNEL_SUCCESS.</summary>
    public bool Success { get; } = success;
}

/// <summary>Data arrived. The event and its bytes are reused from the next read on, so steady transfer allocates nothing per packet:
/// copy what is needed first. Call <see cref="SshEngine.ConsumeData"/> once the bytes are handled; until then they count against the
/// channel window.</summary>
public sealed class ChannelDataReceived : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; internal set; }

    /// <summary>Null for ordinary data, or 1 for standard error. Other extended types are discarded by the engine.</summary>
    public uint? ExtendedDataType { get; internal set; }

    /// <summary>The bytes, valid until the next engine call that reads events or input.</summary>
    public ReadOnlyMemory<byte> Data { get; internal set; }

    internal byte[] Buffer { get; set; } = [];
}

/// <summary>The peer's window grew, so <see cref="SshEngine.SendData"/> accepts data again.</summary>
public sealed class ChannelWindowAvailable(uint channel) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;
}

/// <summary>The peer will send no more data on the channel.</summary>
public sealed class ChannelEofReceived(uint channel) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;
}

/// <summary>The channel is closed in both directions. Requests still awaiting a reply will get none.</summary>
public sealed class ChannelClosed(uint channel) : SshEvent
{
    /// <summary>The local channel number.</summary>
    public uint Channel { get; } = channel;
}

/// <summary>A channel carried nothing for longer than its limit and the engine has closed it;
/// <see cref="ChannelClosed"/> follows.</summary>
public sealed class ChannelTimedOut(uint channel, string channelType, TimeSpan idle) : SshEvent
{
    /// <summary>The channel.</summary>
    public uint Channel { get; } = channel;

    /// <summary>The type that was matched, as <see cref="SshChannelTimeout.ChannelType"/> names them.</summary>
    public string ChannelType { get; } = channelType;

    /// <summary>The limit that passed.</summary>
    public TimeSpan Idle { get; } = idle;
}

/// <summary>A global request arrived that needs the application: a server engine reports forwarding requests its policy allows,
/// cancellations of forwards in place and <c>hostkeys-prove-00@openssh.com</c>; a client engine reports
/// <c>hostkeys-00@openssh.com</c>. Answer with <see cref="SshEngine.ReplyToGlobalRequest"/> when <see cref="WantReply"/> is true.</summary>
public sealed class GlobalRequestReceived(GlobalRequest request, bool wantReply) : SshEvent
{
    /// <summary>The request.</summary>
    public GlobalRequest Request { get; } = request;

    /// <summary>True when the peer waits for a reply.</summary>
    public bool WantReply { get; } = wantReply;
}

/// <summary>The reply to a global request sent with a reply wanted; replies arrive in request order.</summary>
public sealed class GlobalReplyReceived(bool success, ReadOnlyMemory<byte> responseData) : SshEvent
{
    /// <summary>True for SSH_MSG_REQUEST_SUCCESS.</summary>
    public bool Success { get; } = success;

    /// <summary>The request-specific bytes.</summary>
    public ReadOnlyMemory<byte> ResponseData { get; } = responseData;
}

/// <summary>A server engine turned down a channel open or request: the policy does not grant it, the channel's state does not admit
/// it, a limit is reached or the type is unknown. Nothing needs answering; it is there to be logged.</summary>
public sealed class PolicyRefused(string request, uint? channel, string? target) : SshEvent
{
    /// <summary>The channel type or request name. Untrusted text.</summary>
    public string Request { get; } = request;

    /// <summary>The local channel number of a refused channel request, otherwise null.</summary>
    public uint? Channel { get; } = channel;

    /// <summary>The destination, path, subsystem or variable asked for, when there is one. Untrusted text, at most 256
    /// characters.</summary>
    public string? Target { get; } = target;
}
