using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol.Connection;

/// <summary>The connection protocol (RFC 4254): channels, flow control, channel and global requests, and on a server the policy
/// check on each of them. A client refuses forwarded, X11 and agent channels it did not ask for (RFC 4254 §7.2).</summary>
internal sealed partial class ConnectionLayer(ILayerHost host, SshEngineOptions options) : ProtocolLayer(host)
{
    /// <summary>Replies may still be queued this far past <see cref="SshLimits.MaxBufferedBytes"/>, so that bulk data filling the
    /// output does not count against a well-behaved peer.</summary>
    private const int ReplyHeadroom = 1024 * 1024;

    private const int MaxReportedTargetLength = 256;

    private readonly Dictionary<uint, Channel> _channels = [];

    private readonly TimeSpan _keystrokeInterval = options is SshClientEngineOptions client ? client.KeystrokeInterval : default;
    private uint _nextChannel;
    private bool _authenticated;
    private bool _failed;

    public SshEngineOptions Options { get; } = options;

    internal int ChannelCount => _channels.Count;

    /// <summary>The server's grant; deny everything until authentication sets it.</summary>
    public SshSessionPolicy Policy { get; private set; } = SshSessionPolicy.None;

    private bool IsServer => Host.Role == SshRole.Server;

    private SshLimits Limits => Host.Limits;

    public void Authenticated(SshSessionPolicy? policy)
    {
        Policy = policy ?? SshSessionPolicy.None;
        _authenticated = true;
    }

    public override void Receive(ReadOnlySpan<byte> payload)
    {
        if (_failed)
        {
            return;
        }

        if (!_authenticated)
        {
            throw Violation("a connection protocol message arrived before authentication");
        }

        switch (payload.IsEmpty ? default : (SshMessageNumber)payload[0])
        {
            case SshMessageNumber.ChannelData:
                ChannelDataMessage data = ChannelDataMessage.Read(payload);
                OnData(data.RecipientChannel, null, data.Data);
                break;
            case SshMessageNumber.ChannelExtendedData:
                ChannelExtendedDataMessage extended = ChannelExtendedDataMessage.Read(payload);
                OnData(extended.RecipientChannel, extended.DataTypeCode, extended.Data);
                break;
            case SshMessageNumber.ChannelWindowAdjust:
                OnWindowAdjust(ChannelWindowAdjustMessage.Read(payload));
                break;
            case SshMessageNumber.ChannelOpen:
                OnOpen(ChannelOpenMessage.Read(payload));
                break;
            case SshMessageNumber.ChannelOpenConfirmation:
                OnOpenConfirmation(ChannelOpenConfirmationMessage.Read(payload));
                break;
            case SshMessageNumber.ChannelOpenFailure:
                OnOpenFailure(ChannelOpenFailureMessage.Read(payload));
                break;
            case SshMessageNumber.ChannelEof:
                OnEof(ChannelEofMessage.Read(payload).RecipientChannel);
                break;
            case SshMessageNumber.ChannelClose:
                OnClose(ChannelCloseMessage.Read(payload).RecipientChannel);
                break;
            case SshMessageNumber.ChannelRequest:
                OnChannelRequest(ChannelRequestMessage.Read(payload));
                break;
            case SshMessageNumber.ChannelSuccess:
                OnChannelReply(ChannelSuccessMessage.Read(payload).RecipientChannel, true);
                break;
            case SshMessageNumber.ChannelFailure:
                OnChannelReply(ChannelFailureMessage.Read(payload).RecipientChannel, false);
                break;
            case SshMessageNumber.GlobalRequest:
                OnGlobalRequest(GlobalRequestMessage.Read(payload));
                break;
            case SshMessageNumber.RequestSuccess:
                OnGlobalReply(true, RequestSuccessMessage.Read(payload).ResponseData);
                break;
            case SshMessageNumber.RequestFailure:
                RequestFailureMessage.Read(payload);
                OnGlobalReply(false, default);
                break;
            default:
                throw Violation("an unassigned connection protocol message arrived");
        }
    }

    public override TimeSpan? NextDeadline => TimeoutDeadline is { } idle && !(KeystrokeDeadline < idle) ? idle : KeystrokeDeadline;

    public override void Advance()
    {
        AdvanceKeystrokes();
        AdvanceTimeouts();
    }

    public override void Dispose()
    {
        DisposeData();
        foreach (Channel channel in _channels.Values)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(channel.Held);
        }

        _channels.Clear();
        _inboundGlobal.Clear();
        _outboundGlobal.Clear();
        base.Dispose();
    }

    private static SshProtocolException Violation(string message) => new(SshDisconnectReason.ProtocolError, "Protocol violation: " + message + ".");

    private void Fail(string message)
    {
        _failed = true;
        Host.Close(Violation(message), SshDisconnectReason.ProtocolError, message);
    }

    /// <summary>Sends an answer the peer provoked. A peer that keeps asking without reading the answers is cut off.</summary>
    private void Answer(ISshMessage message)
    {
        if (_failed)
        {
            return;
        }

        if (Host.PendingOutputBytes > (long)Limits.MaxBufferedBytes + ReplyHeadroom)
        {
            Fail("the peer is not reading the replies it asks for");
            return;
        }

        Host.Send(message);
    }

    /// <summary>Tells the application, for its audit trail, that the server turned something down.</summary>
    private void Refused(string request, uint? channel, string? target = null)
    {
        if (IsServer)
        {
            if (target?.Length > MaxReportedTargetLength)
            {
                target = target[..MaxReportedTargetLength];
            }

            Host.Raise(new PolicyRefused(request, channel, target));
        }
    }

    /// <summary>The channel a command names, or null once it has closed: a command racing the peer's close does nothing.</summary>
    private Channel? Find(uint id)
    {
        if (_channels.TryGetValue(id, out Channel? channel))
        {
            return channel;
        }

        return id < _nextChannel ? null : throw new InvalidOperationException($"There is no channel {id}.");
    }

    /// <summary>The channel a peer's message names, which must be one it was told about and has not closed.</summary>
    private Channel Addressed(uint id) =>
        _channels.TryGetValue(id, out Channel? channel) && channel.State == ChannelState.Open
            ? channel
            : throw Violation($"a message names channel {id}, which is not open");
}
