using System.Linq;
using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// Data transfer and flow control (RFC 4254 §5.2).
//
// Memory: every byte the peer is allowed to send, or has sent and the application has not consumed, is charged against
// SshLimits.MaxBufferedBytes. A channel starts with a share of that and grows towards SshLimits.ChannelWindowSize as it is used.
// No channel is granted less than one maximum packet, so none is ever stuck; the bound is therefore MaxBufferedBytes plus
// MaxChannels packets.
internal sealed partial class ConnectionLayer
{
    private const int PooledEvents = 64;

    /// <summary>For tests: the bytes charged against the buffer limit.</summary>
    internal long ChargedBytes => _charged;

    // Bytes before the data in SSH_MSG_CHANNEL_EXTENDED_DATA: number, channel, type, length.
    private const int DataHeaderLength = 13;

    private readonly Stack<ChannelDataReceived> _spare = new();

    /// <summary>Unconsumed bytes of channels the peer closed, still charged until the application consumes them or closes.</summary>
    private readonly Dictionary<uint, long> _retained = [];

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

            long room = (long)Limits.MaxBufferedBytes - Host.PendingOutputBytes - header;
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
            if (_retained.TryGetValue(id, out long left))
            {
                long taken = Math.Min(left, count);
                _charged -= taken;
                if (left == taken)
                {
                    _retained.Remove(id);
                }
                else
                {
                    _retained[id] = left - taken;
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

        // Events whose bytes are all consumed have been read, so they can carry the next data.
        long consumed = (long)channel.HeadConsumed + count;
        while (channel.Delivered.TryPeek(out ChannelDataReceived? oldest) && oldest.Data.Length <= consumed)
        {
            consumed -= oldest.Data.Length;
            channel.Delivered.Dequeue();
            if (_spare.Count < PooledEvents)
            {
                _spare.Push(oldest);
            }
        }

        channel.HeadConsumed = (int)consumed;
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
            received.Buffer = new byte[data.Length];
        }

        data.CopyTo(received.Buffer);
        received.Channel = id;
        received.ExtendedDataType = type;
        received.Data = received.Buffer.AsMemory(0, data.Length);
        channel.Delivered.Enqueue(received);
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

            if (_retained.Count >= Limits.MaxChannels)
            {
                uint oldest = _retained.Keys.Min();
                ReleaseRetained(oldest);
            }

            _retained.Add(channel.Id, channel.Unconsumed);
        }
    }

    private void ReleaseRetained(uint id)
    {
        if (_retained.Remove(id, out long bytes))
        {
            _charged -= bytes;
        }
    }

    private void DisposeData()
    {
        foreach (Channel channel in _channels.Values)
        {
            foreach (ChannelDataReceived received in channel.Delivered)
            {
                CryptographicOperations.ZeroMemory(received.Buffer);
            }
        }

        foreach (ChannelDataReceived received in _spare)
        {
            CryptographicOperations.ZeroMemory(received.Buffer);
        }

        CryptographicOperations.ZeroMemory(_scratch);
        _spare.Clear();
        _retained.Clear();
    }
}
