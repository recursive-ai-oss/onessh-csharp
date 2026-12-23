using System.Linq;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// Opening and closing (RFC 4254 §5.1, §5.3).
internal sealed partial class ConnectionLayer
{
    public uint OpenChannel(ChannelOpenData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data is SessionOpenData && _noMoreSessionsSent)
        {
            throw new InvalidOperationException("No session can be opened after no-more-sessions@openssh.com was sent.");
        }

        if (_channels.Count >= Limits.MaxChannels)
        {
            throw new SshChannelOpenException(data.ChannelType, SshChannelOpenFailureReason.ResourceShortage,
                $"This connection already has {Limits.MaxChannels} channels, the limit (SshLimits.MaxChannels).");
        }

        var channel = new Channel(NextChannelId(), ChannelState.Opening, data);
        uint window = GrantInitialWindow(channel);
        _channels.Add(channel.Id, channel);
        Host.Send(new ChannelOpenMessage(channel.Id, window, (uint)Limits.ChannelMaxPacketSize, data));
        return channel.Id;
    }

    public void AcceptChannel(uint id)
    {
        if (Find(id) is not { } channel)
        {
            return;
        }

        if (channel.State != ChannelState.Offered)
        {
            throw new InvalidOperationException($"Channel {id} is not waiting to be accepted.");
        }

        channel.State = ChannelState.Open;
        uint window = GrantInitialWindow(channel);
        StartTimeout(channel);
        Host.Send(new ChannelOpenConfirmationMessage(channel.RemoteId, channel.Id, window, (uint)Limits.ChannelMaxPacketSize));
    }

    public void RejectChannel(uint id, SshChannelOpenFailureReason reason, string description)
    {
        ArgumentNullException.ThrowIfNull(description);
        if (Find(id) is not { } channel)
        {
            return;
        }

        if (channel.State != ChannelState.Offered)
        {
            throw new InvalidOperationException($"Channel {id} is not waiting to be accepted.");
        }

        _channels.Remove(id);
        Host.Send(new ChannelOpenFailureMessage(channel.RemoteId, reason, description, string.Empty));
    }

    public void SendEof(uint id)
    {
        if (Find(id) is not { } channel || channel.CloseSent || channel.EofSent)
        {
            return;
        }

        RequireOpen(channel);
        FlushHeld(channel);
        channel.EofSent = true;
        Host.Send(new ChannelEofMessage(channel.RemoteId));
    }

    public void CloseChannel(uint id)
    {
        if (Find(id) is not { } channel)
        {
            // The peer closed it; the application now drops what it had not read.
            ReleaseRetained(id);
            return;
        }

        switch (channel.State)
        {
            case ChannelState.Offered:
                RejectChannel(id, SshChannelOpenFailureReason.AdministrativelyProhibited, "Closed before it was accepted.");
                break;
            case ChannelState.Opening:
                // There is no peer number to close yet; do it when the answer arrives.
                channel.CloseRequested = true;
                break;
            default:
                if (!channel.CloseSent)
                {
                    SendClose(channel);
                    Discard(channel);
                }

                break;
        }
    }

    private static void RequireOpen(Channel channel)
    {
        if (channel.State != ChannelState.Open)
        {
            throw new InvalidOperationException($"Channel {channel.Id} is not open yet.");
        }
    }

    private uint NextChannelId()
    {
        // Numbers are not reused until the counter wraps, so a late command cannot reach a newer channel.
        while (_channels.ContainsKey(_nextChannel) || _retained.ContainsKey(_nextChannel))
        {
            _nextChannel++;
        }

        return _nextChannel++;
    }

    private void SendClose(Channel channel)
    {
        FlushHeld(channel);
        channel.CloseSent = true;
        channel.Inbound.Clear();
        Answer(new ChannelCloseMessage(channel.RemoteId));
    }

    // Nothing could ever be sent on such a channel, and no later event would say so.
    private static void RequirePacketSize(uint maximumPacketSize)
    {
        if (maximumPacketSize == 0)
        {
            throw Violation("a channel has a maximum packet size of zero");
        }
    }

    private void OnOpen(ChannelOpenMessage open)
    {
        RequirePacketSize(open.MaximumPacketSize);
        if (!IsServer && open.Data is SessionOpenData or DirectTcpipOpenData or DirectStreamLocalOpenData)
        {
            Refuse(open, SshChannelOpenFailureReason.AdministrativelyProhibited, "A client does not accept this channel type.");
            return;
        }

        if (IsServer && open.Data is SessionOpenData && _noMoreSessions)
        {
            // PROTOCOL §2.2: a session after no-more-sessions aborts the connection.
            Refused(open.Data.ChannelType, null);
            Fail("a session was opened after no-more-sessions@openssh.com");
            return;
        }

        if (open.Data is UnknownChannelOpenData)
        {
            Refuse(open, SshChannelOpenFailureReason.UnknownChannelType, "Unknown channel type.");
            return;
        }

        if (!(IsServer ? PolicyAllows(open.Data) : ClientRequested(open.Data)))
        {
            Refuse(open, SshChannelOpenFailureReason.AdministrativelyProhibited, "Not allowed.");
            return;
        }

        if (_channels.Count >= Limits.MaxChannels || _retainedFromPeer >= Limits.MaxChannels || (IsServer && open.Data is SessionOpenData && SessionCount() >= Policy.MaxSessions))
        {
            Refuse(open, SshChannelOpenFailureReason.ResourceShortage, "Too many channels.");
            return;
        }

        if (!IsServer && open.Data is X11OpenData)
        {
            UseX11Grant();
        }

        var channel = new Channel(NextChannelId(), ChannelState.Offered, open.Data)
        {
            FromPeer = true,
            RemoteId = open.SenderChannel,
            RemoteWindow = open.InitialWindowSize,
            RemoteMaxPacket = open.MaximumPacketSize,
        };
        _channels.Add(channel.Id, channel);
        Host.Raise(new ChannelOpenRequested(channel.Id, open.Data));
    }

    private void Refuse(ChannelOpenMessage open, SshChannelOpenFailureReason reason, string description)
    {
        Refused(open.Data.ChannelType, null, open.Data switch
        {
            DirectTcpipOpenData direct => $"{direct.Address}:{direct.Port}",
            DirectStreamLocalOpenData local => local.SocketPath,
            _ => null,
        });
        Answer(new ChannelOpenFailureMessage(open.SenderChannel, reason, description, string.Empty));
    }

    private int SessionCount()
    {
        int count = 0;
        foreach (Channel channel in _channels.Values)
        {
            if (channel.IsSession)
            {
                count++;
            }
        }

        return count;
    }

    private bool PolicyAllows(ChannelOpenData data) => data switch
    {
        SessionOpenData => (Policy.AllowShell || Policy.AllowExec || !Policy.Subsystems.IsEmpty || Policy.Scp is { Read: true } or { Write: true })
            && Policy.MaxSessions > 0,
        DirectTcpipOpenData direct => direct.Port != 0 && PolicyRules.AllowsHost(Policy.LocalForwarding, direct.Address, direct.Port),
        DirectStreamLocalOpenData local => PolicyRules.AllowsPath(Policy.LocalStreamForwarding, local.SocketPath),
        // The other types travel from server to client only.
        _ => false,
    };

    // RFC 4254 §7.2 and §6.3.2: a client takes only what it asked for.
    private bool ClientRequested(ChannelOpenData data)
    {
        switch (data)
        {
            case ForwardedTcpipOpenData tcp:
                return HasRemoteForward(tcp.Port);
            case ForwardedStreamLocalOpenData local:
                return HasRemoteStreamForward(local.SocketPath);
            case X11OpenData:
                return _channels.Values.Any(static c => !c.CloseSent && c.X11 != X11Grant.None);
            case AuthAgentOpenData:
                return _channels.Values.Any(static c => !c.CloseSent && c.Agent);
            default:
                return false;
        }
    }

    private void UseX11Grant()
    {
        Channel? single = null;
        foreach (Channel channel in _channels.Values)
        {
            if (!channel.CloseSent && channel.X11 == X11Grant.Any)
            {
                return;
            }

            if (!channel.CloseSent && channel.X11 == X11Grant.Single)
            {
                single = channel;
            }
        }

        if (single is not null)
        {
            single.X11 = X11Grant.None;
        }
    }

    private Channel Opening(uint id) =>
        _channels.TryGetValue(id, out Channel? channel) && channel.State == ChannelState.Opening
            ? channel
            : throw Violation($"an answer names channel {id}, which is not being opened");

    private void OnOpenConfirmation(ChannelOpenConfirmationMessage message)
    {
        Channel channel = Opening(message.RecipientChannel);
        RequirePacketSize(message.MaximumPacketSize);
        channel.State = ChannelState.Open;
        channel.RemoteId = message.SenderChannel;
        channel.RemoteWindow = message.InitialWindowSize;
        channel.RemoteMaxPacket = message.MaximumPacketSize;
        if (channel.CloseRequested)
        {
            SendClose(channel);
            return;
        }

        StartTimeout(channel);
        Host.Raise(new ChannelOpened(channel.Id));
    }

    private void OnOpenFailure(ChannelOpenFailureMessage message)
    {
        Channel channel = Opening(message.RecipientChannel);
        Remove(channel, retain: false);
        Host.Raise(new ChannelOpenFailed(channel.Id, message.Reason, message.Description));
    }

    private void OnEof(uint id)
    {
        Channel channel = Addressed(id);
        if (channel.EofReceived)
        {
            throw Violation("a second end of file arrived on a channel");
        }

        channel.EofReceived = true;
        if (!channel.CloseSent)
        {
            Host.Raise(new ChannelEofReceived(id));
        }
    }

    private void OnClose(uint id)
    {
        Channel channel = Addressed(id);
        bool closedByUs = channel.CloseSent;
        if (!closedByUs)
        {
            // RFC 4254 §5.3: answer with our own close; the channel is then closed in both directions.
            SendClose(channel);
        }

        if (_failed)
        {
            return;
        }

        Remove(channel, retain: !closedByUs);
        Host.Raise(new ChannelClosed(id));
    }
}
