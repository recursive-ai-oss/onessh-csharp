using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using RecursiveAI.OneSsh.Cryptography;

namespace RecursiveAI.OneSsh.Timing;

/// <summary>
/// Opening one received packet. Every call gets protectors of its own, built the same way for both classes: a sender seals the
/// packet, one tag byte is then spoiled, and only the receiver's opening is timed. The classes differ in where the spoiled byte
/// is, or in what the sealed bytes say. With fixed keys each class is one packet for the whole run, so a difference between the
/// classes may belong to those two byte strings; a claim about a field needs fresh keys and bytes for every call.
/// </summary>
internal sealed class OpenTarget : TimingTarget, IDisposable
{
    private readonly CipherSpec _cipher;
    private readonly MacSpec? _mac;
    private readonly byte[] _key;
    private readonly byte[] _iv;
    private readonly byte[] _macKey;
    private readonly byte[][] _plain = new byte[2][];
    private readonly bool _spoilByClass;
    private readonly bool _fresh;
    private readonly byte[] _packet;
    private PacketProtector? _receiver;
    private int _length;

    /// <param name="cipher">The cipher.</param>
    /// <param name="mac">The MAC, or null for an AEAD cipher.</param>
    /// <param name="check">The name of what is compared.</param>
    /// <param name="lengths">packet_length of each class.</param>
    /// <param name="paddings">padding_length of each class.</param>
    /// <param name="spoilByClass">Class 0 spoils the first tag byte and class 1 the last; otherwise both spoil the last.</param>
    /// <param name="fresh">New keys, IV and packet contents for every call, in both classes alike.</param>
    public OpenTarget(
        string cipher, string? mac, string check, (int, int) lengths, (byte, byte) paddings, bool spoilByClass, bool fresh = false)
        : base(mac is null ? cipher : cipher + " " + mac, check)
    {
        _cipher = CipherSpec.Find(cipher) ?? throw new ArgumentException(cipher, nameof(cipher));
        _mac = mac is null ? null : MacSpec.Find(mac);
        _key = RandomNumberGenerator.GetBytes(_cipher.KeyLength);
        _iv = RandomNumberGenerator.GetBytes(_cipher.IvLength);
        _macKey = RandomNumberGenerator.GetBytes(_mac?.KeyLength ?? 0);
        _spoilByClass = spoilByClass;
        _fresh = fresh;
        int longest = 0;
        foreach ((int index, int length, byte padding) in new[] { (0, lengths.Item1, paddings.Item1), (1, lengths.Item2, paddings.Item2) })
        {
            byte[] plain = new byte[4 + length];
            BinaryPrimitives.WriteInt32BigEndian(plain, length);
            plain[4] = padding;
            _plain[index] = plain;
            longest = Math.Max(longest, plain.Length);
        }

        _packet = new byte[longest + 64]; // room for the longest tag
    }

    public override void Prepare(int inputClass)
    {
        if (_fresh)
        {
            RandomNumberGenerator.Fill(_key);
            RandomNumberGenerator.Fill(_iv);
            RandomNumberGenerator.Fill(_macKey);
        }

        using PacketProtector sender = PacketProtectors.Create(_cipher, _mac, _key, _iv, _macKey, sending: true);
        _receiver?.Dispose();
        _receiver = PacketProtectors.Create(_cipher, _mac, _key, _iv, _macKey, sending: false);
        byte[] plain = _plain[inputClass];
        _length = plain.Length + sender.TagLength;
        Span<byte> packet = _packet.AsSpan(0, _length);
        plain.CopyTo(packet);
        if (_fresh)
        {
            // Everything behind padding_length, padding included.
            RandomNumberGenerator.Fill(packet[5..plain.Length]);
        }

        sender.Seal(0, packet);

        // Arithmetic, not a branch, so both classes reach the timed call by the same path.
        int position = _spoilByClass ? inputClass * (sender.TagLength - 1) : sender.TagLength - 1;
        packet[plain.Length + position] ^= 1;
        _receiver.OpenLength(0, packet[.._receiver.LengthPrefixSize]);
    }

    public override void Run()
    {
        if (_receiver!.Open(0, _packet.AsSpan(0, _length)))
        {
            throw new InvalidOperationException("A spoiled packet was accepted.");
        }
    }

    public void Dispose() => _receiver?.Dispose();
}

/// <summary>The planted difference: the work of a MAC, then a comparison that stops at the first unequal byte.</summary>
internal sealed class EarlyExitControl : TimingTarget
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _data = RandomNumberGenerator.GetBytes(256);
    private readonly byte[] _expected = new byte[32];
    private readonly byte[] _received = new byte[32];

    public EarlyExitControl()
        : base("control", "early-exit compare") => MustDiffer = true;

    public override void Prepare(int inputClass)
    {
        HMACSHA256.HashData(_key, _data, _received);
        _received[inputClass * 31] ^= 1;
    }

    public override void Run()
    {
        HMACSHA256.HashData(_key, _data, _expected);
        if (Same(_expected, _received))
        {
            throw new InvalidOperationException("A spoiled tag was accepted.");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool Same(byte[] a, byte[] b)
    {
        for (int i = 0; i < a.Length; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }

        return true;
    }
}

internal static class Targets
{
    private const string Etm = "-etm@openssh.com";

    /// <summary>The padding check of CBC with a MAC over the plaintext, beside two comparisons that tell it apart from a mere
    /// difference between two fixed packets: two possible paddings, and the same input twice. Each case is run with keys of
    /// its own <paramref name="keys"/> times, the cases taking turns.</summary>
    public static IEnumerable<TimingTarget> Padding(int keys)
    {
        yield return new EarlyExitControl();
        for (int key = 1; key <= keys; key++)
        {
            foreach (byte padding in new byte[] { 255, 5, 4 })
            {
                yield return new OpenTarget(
                    "aes128-cbc", "hmac-sha2-256", $"padding 4 against {padding}, keys {key}", (252, 252), (4, padding), spoilByClass: false);
            }
        }
    }

    public static IEnumerable<TimingTarget> All()
    {
        yield return new EarlyExitControl();
        foreach ((string cipher, string? mac) in new (string, string?)[]
        {
            ("aes128-gcm@openssh.com", null),
            ("chacha20-poly1305@openssh.com", null),
            ("aes128-ctr", "hmac-sha2-256"), ("aes128-ctr", "hmac-sha2-256" + Etm), ("aes128-ctr", "hmac-sha2-512" + Etm),
            ("aes128-ctr", "umac-64@openssh.com"), ("aes128-ctr", "umac-128" + Etm),
            ("aes128-cbc", "hmac-sha2-256"), ("aes128-cbc", "hmac-sha2-256" + Etm),
        })
        {
            // packet_length that fills whole blocks: with the four length bytes outside the blocks for AEAD and encrypt-then-MAC.
            int length = mac is null || mac.EndsWith(Etm, StringComparison.Ordinal) ? 256 : 252;
            yield return new OpenTarget(cipher, mac, "tag comparison", (length, length), (4, 4), spoilByClass: true);

            // A packet that fails its tag must take as long whether or not its padding_length is possible.
            yield return new OpenTarget(cipher, mac, "padding not looked at before the tag", (length, length), (4, 255), spoilByClass: false, fresh: true);
        }

        // Known and documented: with CBC and a MAC over the plaintext, how long a bad packet takes follows its decrypted length.
        yield return new OpenTarget("aes128-cbc", "hmac-sha2-256", "packet length (known to differ)", (28, 1020), (4, 4), spoilByClass: false)
        {
            MustDiffer = true,
        };
    }
}
