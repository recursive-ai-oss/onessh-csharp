using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneSsh.Messages;

using RecursiveAI.OneSsh.Protocol.Transport;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// Data transfer and flow control (RFC 4254 §5.2).
//
// Memory: every byte the peer is allowed to send, or has sent and the application has not consumed, is charged against
// SshLimits.MaxBufferedBytes. A channel starts with a share of that and grows towards SshLimits.ChannelWindowSize as it is used.
// No channel is granted less than one maximum packet, so none is ever stuck; the bound is therefore MaxBufferedBytes plus
// MaxChannels packets, and as many again for closed channels whose bytes are still unread. The layer itself keeps nothing for data it has handed over but the count: an event is done with at the
// next read, and one object per unconsumed packet would cost many times the bytes of a small one.
internal sealed partial class ConnectionLayer
{
    private const int PooledEvents = 64;
    private const int SmallestReusedBuffer = 256;

    /// <summary>For tests: the bytes charged against the buffer limit.</summary>
    internal long ChargedBytes => _charged;

    // Bytes before the data in SSH_MSG_CHANNEL_EXTENDED_DATA: number, channel, type, length.
    private const int DataHeaderLength = 13;

    private readonly Stack<ChannelDataReceived> _spare = new();

    /// <summary>Unconsumed bytes of channels the peer closed, still charged until the application consumes them or closes.</summary>
    private readonly Dictionary<uint, (long Bytes, bool FromPeer)> _retained = [];

    // How many of them the peer opened. They are bounded by the channel limit, apart from the open channels, so that opening,
    // filling and closing channels nobody reads stays within the limits, while one that is still being read does not stand in
    // the way of its successor.
    private int _retainedFromPeer;

    private long _charged;
    private byte[]? _scratch;

    public int SendData(uint id, ReadOnlySpan<byte> data, uint? extendedDataType)
    {
        // Zero means "try again later", so a channel that will never take data throws instead.
        if (Find(id) is not { } channel || channel.CloseSent)
        {
            throw new InvalidOperationException($"Channel {id} is closed.");
        }

        RequireOpen(channel);
        if (channel.EofSent)
        {
            throw new InvalidOperationException($"End of file was already sent on channel {id}.");
        }

        if (channel.Paced && extendedDataType is null && TryPace(channel, data) is int paced)
        {
            if (paced > 0)
            {
                Traffic(channel);
            }

            return paced;
        }

        long maxChunk = Math.Min(channel.RemoteMaxPacket, (uint)Limits.ChannelMaxPacketSize);
        int header = extendedDataType is null ? DataHeaderLength - 4 : DataHeaderLength;
        int sent = 0;
        while (sent < data.Length)
        {
            if (channel.RemoteWindow == 0)
            {
                channel.WaitingForWindow = true;
                break;
            }

            // Half of what the transport queues at most, so that a very large limit makes data wait and does not end in its error.
            long room = (long)Math.Min(Limits.MaxBufferedBytes, TransportLayer.MaxQueuedOutput / 2) - Host.PendingOutputBytes - header;
            int length = (int)Math.Min(Math.Min(data.Length - sent, maxChunk), Math.Min(channel.RemoteWindow, room));
            if (length <= 0)
            {
                break;
            }

            Span<byte> payload = Scratch(header + length);
            payload[0] = (byte)(extendedDataType is null ? SshMessageNumber.ChannelData : SshMessageNumber.ChannelExtendedData);
            BinaryPrimitives.WriteUInt32BigEndian(payload[1..], channel.RemoteId);
            if (extendedDataType is uint type)
            {
                BinaryPrimitives.WriteUInt32BigEndian(payload[5..], type);
            }

            BinaryPrimitives.WriteUInt32BigEndian(payload[(header - 4)..], (uint)length);
            data.Slice(sent, length).CopyTo(payload[header..]);
            channel.RemoteWindow -= (uint)length;
            sent += length;
            Host.SendPayload(payload);
        }

        if (sent > 0)
        {
            Traffic(channel);
        }

        return sent;
    }

    public void ConsumeData(uint id, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (Find(id) is not { } channel)
        {
            if (_retained.TryGetValue(id, out (long Bytes, bool FromPeer) left))
            {
                if (left.Bytes <= count)
                {
                    ReleaseRetained(id);
                }
                else
                {
                    _charged -= count;
                    _retained[id] = (left.Bytes - count, left.FromPeer);
                }
            }

            return;
        }

        if (channel.CloseSent)
        {
            return;
        }

        if (count > channel.Unconsumed)
        {
            throw new InvalidOperationException($"Channel {id} has {channel.Unconsumed} unconsumed bytes, not {count}.");
        }

        channel.Unconsumed -= count;
        _charged -= count;

        Replenish(channel);
    }

    private long WindowFloor => Math.Min(Limits.ChannelMaxPacketSize, Limits.ChannelWindowSize);

    private uint GrantInitialWindow(Channel channel)
    {
        long share = Math.Max(WindowFloor, Math.Min(Limits.ChannelWindowSize, Limits.MaxBufferedBytes / Math.Max(1, Limits.MaxChannels)));
        long window = Math.Max(WindowFloor, Math.Min(share, Limits.MaxBufferedBytes - _charged));
        channel.WindowTarget = share;
        channel.LocalWindow = window;
        _charged += window;
        return (uint)window;
    }

    private void Replenish(Channel channel)
    {
        if (channel.EofReceived || channel.CloseSent)
        {
            return;
        }

        long held = channel.LocalWindow + channel.Unconsumed;
        long allowed = Math.Max(WindowFloor, Math.Min(channel.WindowTarget, Limits.MaxBufferedBytes - (_charged - held)));
        long grant = allowed - held;
        if (grant <= 0 || (grant < allowed / 2 && channel.LocalWindow >= Limits.ChannelMaxPacketSize))
        {
            return;
        }

        channel.LocalWindow += grant;
        _charged += grant;
        channel.WindowTarget = Math.Min(channel.WindowTarget * 2, Limits.ChannelWindowSize);
        Span<byte> payload = Scratch(9);
        payload[0] = (byte)SshMessageNumber.ChannelWindowAdjust;
        BinaryPrimitives.WriteUInt32BigEndian(payload[1..], channel.RemoteId);
        BinaryPrimitives.WriteUInt32BigEndian(payload[5..], (uint)grant);
        Host.SendPayload(payload);
    }

    private Span<byte> Scratch(int length)
    {
        if (_scratch is null || _scratch.Length < length)
        {
            _scratch = new byte[Math.Max(length, Math.Min(Limits.ChannelMaxPacketSize, 32 * 1024) + DataHeaderLength)];
        }

        return _scratch.AsSpan(0, length);
    }

    private void OnData(uint id, uint? type, ReadOnlySpan<byte> data)
    {
        Channel channel = Addressed(id);
        if (channel.EofReceived)
        {
            throw Violation("data arrived after end of file");
        }

        if (data.Length > Limits.ChannelMaxPacketSize)
        {
            throw Violation("data is larger than the maximum packet size of the channel");
        }

        if (data.Length > channel.LocalWindow)
        {
            throw Violation("data is beyond the channel window");
        }

        if (data.IsEmpty)
        {
            return;
        }

        channel.LocalWindow -= data.Length;
        Traffic(channel);

        // Data in flight when we closed (RFC 4254 §5.3) is counted against the window and dropped.
        if (channel.CloseSent)
        {
            _charged -= data.Length;
            return;
        }

        // Standard error is the only extended type defined; others are credited back unseen.
        if (type is not (null or ChannelExtendedDataMessage.StandardError))
        {
            _charged -= data.Length;
            Replenish(channel);
            return;
        }

        channel.Unconsumed += data.Length;
        if (!_spare.TryPop(out ChannelDataReceived? received))
        {
            received = new ChannelDataReceived();
        }

        if (received.Buffer.Length < data.Length)
        {
            CryptographicOperations.ZeroMemory(received.Buffer);
            // An event that has carried data before is one of the few kept for reuse, so its new buffer is rounded up to serve
            // the slightly larger packets that follow. A first buffer is exact: a peer chooses how many events are waiting to be
            // read, and each must cost no more than it carries.
            int size = received.Buffer.Length == 0
                ? data.Length
                : (int)BitOperations.RoundUpToPowerOf2((uint)Math.Max(data.Length, SmallestReusedBuffer));
            received.Buffer = new byte[size];
        }

        data.CopyTo(received.Buffer);
        received.Channel = id;
        received.ExtendedDataType = type;
        received.Data = received.Buffer.AsMemory(0, data.Length);
        Host.Raise(received);
    }

    private void OnWindowAdjust(ChannelWindowAdjustMessage message)
    {
        Channel channel = Addressed(message.RecipientChannel);
        if ((ulong)channel.RemoteWindow + message.BytesToAdd > uint.MaxValue)
        {
            // RFC 4254 §5.2: the window must not be increased above 2^32 - 1.
            throw Violation("a window adjust overflows the window");
        }

        channel.RemoteWindow += message.BytesToAdd;
        if (channel.WaitingForWindow && channel.RemoteWindow > 0 && !channel.CloseSent && !channel.EofSent)
        {
            channel.WaitingForWindow = false;
            Host.Raise(channel.WindowEvent ??= new ChannelWindowAvailable(channel.Id));
        }
    }

    /// <summary>The application closed the channel: nothing more will be consumed. The window the peer still holds stays charged
    /// until the channel is gone.</summary>
    private void Discard(Channel channel)
    {
        _charged -= channel.Unconsumed;
        channel.Unconsumed = 0;
    }

    private void Remove(Channel channel, bool retain)
    {
        _channels.Remove(channel.Id);
        _charged -= channel.LocalWindow;
        if (channel.Unconsumed > 0)
        {
            if (!retain)
            {
                _charged -= channel.Unconsumed;
                return;
            }

            _retained.Add(channel.Id, (channel.Unconsumed, channel.FromPeer));
            _retainedFromPeer += channel.FromPeer ? 1 : 0;
        }
    }

    /// <summary>The application has read the event and moved on; it can carry the next data.</summary>
    public void Recycle(ChannelDataReceived received)
    {
        if (_spare.Count < PooledEvents)
        {
            _spare.Push(received);
        }
        else
        {
            CryptographicOperations.ZeroMemory(received.Buffer);
        }
    }

    private void ReleaseRetained(uint id)
    {
        if (_retained.Remove(id, out (long Bytes, bool FromPeer) left))
        {
            _charged -= left.Bytes;
            _retainedFromPeer -= left.FromPeer ? 1 : 0;
        }
    }

    private void DisposeData()
    {
        foreach (ChannelDataReceived received in _spare)
        {
            CryptographicOperations.ZeroMemory(received.Buffer);
        }

        CryptographicOperations.ZeroMemory(_scratch);
        _spare.Clear();
        _retained.Clear();
    }
}
