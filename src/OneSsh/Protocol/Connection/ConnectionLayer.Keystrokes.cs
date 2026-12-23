using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// Keystroke timing (ssh_config(5) ObscureKeystrokeTiming; the figures below observed against OpenSSH 10.6).
//
// The first small write on a paced channel leaves at once and starts the clock. Until the clock stops, small writes wait for the
// next interval, and an interval with nothing to carry sends a ping of the same size (PROTOCOL section 1.8). The clock stops one
// to three seconds after the last write, or at once when a large write shows that this is not typing.
internal sealed partial class ConnectionLayer
{
    // ssh sends a write of 200 bytes at its pace and one of 240 at once.
    private const int MaxTypedBytes = 220;

    private const int MinChaffMilliseconds = 1000;
    private const int MaxChaffMilliseconds = 3000;

    private TimeSpan? _tick;
    private TimeSpan _chaffUntil;
    private bool _starting;
    private bool _typed;

    // A command does not say what the time is, so a start asks to be called at once and counts from there.
    private TimeSpan? KeystrokeDeadline => _starting ? Host.Now : _tick;

    // The number of bytes taken to send later, or null when the data is to be sent now.
    private int? TryPace(Channel channel, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty || !Host.PeerSupportsPing)
        {
            return null;
        }

        if (channel.HeldCount + data.Length > MaxTypedBytes)
        {
            StopPacing();
            return null;
        }

        if (_tick is null && !_starting)
        {
            _starting = true;
            return null;
        }

        int count = (int)Math.Min(data.Length, channel.RemoteWindow);
        if (count == 0)
        {
            channel.WaitingForWindow = true;
            return 0;
        }

        channel.Held ??= new byte[MaxTypedBytes];
        data[..count].CopyTo(channel.Held.AsSpan(channel.HeldCount));
        channel.HeldCount += count;
        channel.RemoteWindow -= (uint)count;
        _typed = true;
        return count;
    }

    private void StopPacing()
    {
        foreach (Channel channel in _channels.Values)
        {
            FlushHeld(channel);
        }

        _tick = null;
        _starting = _typed = false;
    }

    private bool FlushHeld(Channel channel)
    {
        if (channel.HeldCount == 0 || channel.CloseSent)
        {
            return false;
        }

        const int Header = 9; // Number, channel, length.
        Span<byte> payload = Scratch(Header + channel.HeldCount);
        payload[0] = (byte)SshMessageNumber.ChannelData;
        BinaryPrimitives.WriteUInt32BigEndian(payload[1..], channel.RemoteId);
        BinaryPrimitives.WriteUInt32BigEndian(payload[5..], (uint)channel.HeldCount);
        channel.Held.AsSpan(0, channel.HeldCount).CopyTo(payload[Header..]);

        // What is typed may be a password.
        CryptographicOperations.ZeroMemory(channel.Held.AsSpan(0, channel.HeldCount));
        channel.HeldCount = 0;
        Host.SendPayload(payload);
        CryptographicOperations.ZeroMemory(payload);
        return true;
    }

    private void AdvanceKeystrokes()
    {
        TimeSpan now = Host.Now;
        if (_starting)
        {
            _starting = false;
            _tick = now + _keystrokeInterval;
            _chaffUntil = now + ChaffTime();
            return;
        }

        if (_tick is not { } tick || now < tick)
        {
            return;
        }

        bool sent = false;
        foreach (Channel channel in _channels.Values)
        {
            sent |= FlushHeld(channel);
        }

        if (_typed)
        {
            _typed = false;
            _chaffUntil = now + ChaffTime();
        }

        if (!sent)
        {
            if (now >= _chaffUntil)
            {
                _tick = null;
                return;
            }

            Host.TrySendChaff();
        }

        // A late call does not make up for the intervals it missed.
        _tick = tick + _keystrokeInterval > now ? tick + _keystrokeInterval : now + _keystrokeInterval;
    }

    private static TimeSpan ChaffTime() =>
        TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32(MinChaffMilliseconds, MaxChaffMilliseconds));
}
