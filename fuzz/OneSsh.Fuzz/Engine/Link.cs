using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Cryptography;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Connection;
using RecursiveAI.OneSsh.Protocol.Transport;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Fuzz.Engine;

/// <summary>A rule of the protocol core was broken. libFuzzer reports it as a crash.</summary>
internal sealed class InvariantException(string message) : Exception(message);

/// <summary>The fuzzer's input, read as a script. Reading past the end gives zeroes.</summary>
internal sealed class Script(byte[] data)
{
    private int _at;

    public bool Done => _at >= data.Length;

    public int Byte() => _at < data.Length ? data[_at++] : 0;

    public bool Bit() => (Byte() & 1) != 0;

    public byte[] Bytes(int count)
    {
        byte[] result = new byte[Math.Max(0, Math.Min(count, data.Length - _at))];
        data.AsSpan(_at, result.Length).CopyTo(result);
        _at += result.Length;
        return result;
    }
}

/// <summary>Keys generated once per process.</summary>
internal static class FuzzKeys
{
    public static readonly SshPublicKeyCredential Host = NewKey();
    public static readonly SshPublicKeyCredential User = NewKey();

    public static byte[] Sign(SshPublicKeyCredential key, string algorithm, ReadOnlyMemory<byte> data) =>
        key.SignAsync(algorithm, data.ToArray()).AsTask().GetAwaiter().GetResult();

    private static SshPublicKeyCredential NewKey() =>
        SshCredential.Key(PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true));
}

/// <summary>The other end of the wire: a real transport layer, so that keys, sequence numbers and packet protection are right,
/// with nothing above it. What the script sends through it can therefore be any message at all.</summary>
internal sealed class Peer : ITransportHost, IDisposable
{
    public Peer(SshRole role, SshEngineOptions options, SshLimits limits)
    {
        Role = role;
        Limits = limits;
        Transport = new TransportLayer(this, options);
    }

    public TransportLayer Transport { get; }

    public Queue<SshEvent> Events { get; } = new();

    /// <summary>The service, authentication and connection messages received from the engine under test.</summary>
    public Queue<byte[]> Received { get; } = new();

    public SshRole Role { get; }

    public SshLimits Limits { get; }

    public TimeSpan Now { get; set; }

    public bool IsClosed { get; private set; }

    /// <summary>True once the first key exchange has ended here too, which is when another may be asked for.</summary>
    public bool IsEstablished { get; set; }

    public bool IsInputPaused { get; private set; }

    public bool IsEventQueueFull => false;

    public ReadOnlyMemory<byte> SessionId => Transport.SessionId;

    public ReadOnlyMemory<byte> ServerHostKey => Transport.ServerHostKey;

    public string PeerIdentification => Transport.PeerIdentification;

    public IReadOnlyList<string> ServerSignatureAlgorithms => Transport.ServerSignatureAlgorithms;

    public int PendingOutputBytes => Transport.PendingOutputBytes;

    public void Send(ISshMessage message) => Transport.SendPayload(message.ToPayload());

    public void SendPayload(ReadOnlySpan<byte> payload) => Transport.SendPayload(payload);

    /// <summary>Writes a packet at once, even where a key exchange would hold it back.</summary>
    public void Force(ReadOnlySpan<byte> payload)
    {
        if (!IsClosed && !payload.IsEmpty && Transport.Output.Length < 1 << 20)
        {
            try
            {
                WritePacket(Transport, payload);
            }
            catch (SshException)
            {
                IsClosed = true;
            }
        }
    }

    public void Raise(SshEvent sshEvent) => Events.Enqueue(sshEvent);

    public void Processed(int payloadLength)
    {
    }

    public void PauseInput() => IsInputPaused = true;

    public void ResumeInput() => IsInputPaused = false;

    public void Close(SshException error, SshDisconnectReason reason, string description)
    {
        if (!IsClosed)
        {
            Transport.SendDisconnect(reason, description);
            IsClosed = true;
        }
    }

    public void PeerClosed(SshException error) => IsClosed = true;

    public void CompleteAuthentication(string userName, SshSessionPolicy? policy)
    {
    }

    public void BeginKeyExchange()
    {
    }

    public void BeginAuthentication()
    {
    }

    public bool Dispatch(ReadOnlySpan<byte> payload)
    {
        Received.Enqueue(payload.ToArray());
        return true;
    }

    public void Dispose() => Transport.Dispose();

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "WritePacket")]
    private static extern void WritePacket(TransportLayer transport, ReadOnlySpan<byte> payload);
}

/// <summary>The engine under test joined to a <see cref="Peer"/> by two wires that carry one packet at a time, so that the
/// harness knows which packet did what. The first key exchange and the sequence numbers are checked here, and the memory the
/// engine holds.</summary>
internal sealed class Link : IDisposable
{
    public const int MaxPacket = 35000;

    /// <summary>Small limits, so that the fuzzer reaches them. The bounds checked below follow from these.</summary>
    public static readonly SshLimits Limits = new()
    {
        MaxPacketLength = MaxPacket,
        ChannelWindowSize = 16 * 1024,
        ChannelMaxPacketSize = 4096,
        MaxChannels = 4,
        MaxBufferedBytes = 64 * 1024,
        MaxPendingRequests = 4,
    };

    private static readonly string[] KeyExchanges =
    [
        "curve25519-sha256", "ecdh-sha2-nistp256", "curve25519-sha256", "mlkem768x25519-sha256",
    ];

    // How packets are protected, chosen by the input. The first is what saved inputs from before the choice used; one the build
    // does not have falls back to it.
    private static readonly (string Cipher, string? Mac)[] Protections =
    [
        ("aes128-gcm@openssh.com", null),
        ("aes256-ctr", "hmac-sha2-256-etm@openssh.com"),
        ("aes128-ctr", "hmac-sha2-256"),
        ("aes128-cbc", "hmac-sha2-256"),
        ("aes256-cbc", "hmac-sha2-256-etm@openssh.com"),
        ("chacha20-poly1305@openssh.com", null),
    ];

    public const int ProtectionCount = 6;

    private readonly Wire _toEngine = new();
    private readonly Wire _toPeer = new();
    private readonly bool _strict;
    private bool _modelValid = true;
    private bool _kexInitSeen;
    private long _handed;

    public Link(SshRole role, bool strict, int keyExchange, int compression, bool smallRekey, int protection)
    {
        _strict = strict;
        SshLimits limits = smallRekey ? Limits with { RekeyAfterBytes = 24 * 1024 } : Limits;
        string kex = KeyExchanges[keyExchange % KeyExchanges.Length];
        string[] packing = compression switch { 1 => ["zlib@openssh.com"], 2 => ["zlib"], _ => ["none"] };
        SshRole other = role == SshRole.Server ? SshRole.Client : SshRole.Server;
        (string cipher, string? mac) = Protections[protection % Protections.Length];
        if (!SshAlgorithms.IsAvailable(cipher))
        {
            (cipher, mac) = Protections[0];
        }

        Engine = role == SshRole.Server
            ? SshEngine.CreateServer(ServerOptions(SshRole.Server, limits, kex, packing, cipher, mac))
            : SshEngine.CreateClient(ClientOptions(SshRole.Client, limits, kex, packing, cipher, mac));
        SshEngineOptions theirs = other == SshRole.Server
            ? ServerOptions(other, SshLimits.Default, kex, packing, cipher, mac) with { OfferStrictKeyExchange = strict }
            : ClientOptions(other, SshLimits.Default, kex, packing, cipher, mac) with { OfferStrictKeyExchange = strict };
        Peer = new Peer(other, theirs, SshLimits.Default);
        Engine.Start(Now);
        Peer.Transport.Start();
    }

    public SshEngine Engine { get; }

    public Peer Peer { get; }

    public TimeSpan Now { get; private set; }

    /// <summary>False while the script lets the engine's output pile up.</summary>
    public bool Reading { get; set; } = true;

    public bool Closed => Engine.Phase == SshEnginePhase.Closed;

    public ConnectionLayer Connection => ConnectionOf(Engine);

    private TransportLayer Transport => TransportOf(Engine);

    /// <summary>True while the engine has written something the peer has not read: still in its output, held back for a key
    /// exchange, or on the wire.</summary>
    public bool Unread => Engine.Output.Length > 0 || !_toPeer.Empty || HeldOf(Transport).Length > 0;

    public static void Require(bool condition, string rule)
    {
        if (!condition)
        {
            throw new InvariantException(rule);
        }
    }

    public void Advance(TimeSpan by)
    {
        Now += by;
        Peer.Now = Now;
        if (!Peer.IsClosed)
        {
            Peer.Transport.Advance();
        }

        Engine.Advance(Now);
    }

    /// <summary>Moves what either end has written onto the wires.</summary>
    public void Flush()
    {
        if (Reading)
        {
            _toPeer.Add(Engine.Output.Span);
            Engine.ConsumeOutput(Engine.Output.Length);
        }

        _toEngine.Add(Peer.Transport.Output.Span);
        Peer.Transport.ConsumeOutput(Peer.Transport.Output.Length);
    }

    /// <summary>Takes the engine's events, one of which ends a key exchange when the packet just delivered was NEWKEYS.</summary>
    public bool ReadEvents(Action<SshEvent> handle)
    {
        bool newKeys = false;
        while (Engine.TryReadEvent(out SshEvent? sshEvent))
        {
            newKeys |= sshEvent is KeyExchangeCompleted;
            handle(sshEvent);
        }

        return newKeys;
    }

    /// <summary>Delivers one packet to the engine. False when it has none to take.</summary>
    public bool DeliverToEngine(Action<SshEvent> handle)
    {
        if (Closed || Engine.IsInputPaused || !_toEngine.TryTake(Transport, out byte[]? packet, out bool clear, out bool more))
        {
            return false;
        }

        // During the first key exchange nothing but key exchange messages is accepted. Without strict key exchange a peer
        // may still send the transport's own messages (RFC 4253 §7.1).
        bool mustClose = false;
        // After Push the wire no longer knows where NEWKEYS was, and takes encrypted packets for clear ones.
        if (_modelValid && clear && packet.Length > 5 && BinaryPrimitives.ReadUInt32BigEndian(packet) == packet.Length - 4)
        {
            int number = packet[5];
            mustClose = _strict && _kexInitSeen ? number is not (20 or 21 or (>= 30 and <= 49)) : number is 5 or 6 or 7 or (>= 50 and <= 127);

            // Strict key exchange is only known from the KEXINIT, which must then have been the first packet of all.
            mustClose |= _strict && !_kexInitSeen && number == 20 && _toEngine.Packets > 0;
            _kexInitSeen |= number == 20;
        }

        Receive(packet);
        if (more && !Closed && _toEngine.TryTake(Transport, out byte[]? rest, out _, out _))
        {
            Receive(rest);
        }

        bool newKeys = ReadEvents(handle);

        // With CBC a packet that does not decrypt is swallowed unannounced, not counted, and the connection fails later.
        _modelValid &= DiscardingOf(Transport) == 0;
        Require(!mustClose || Closed, "a message other than key exchange was accepted during the first key exchange");
        if (_modelValid)
        {
            _toEngine.Count(newKeys, _strict);
            Require(Closed || _toEngine.Packets < 0 || Transport.ReceiveSequence == _toEngine.Packets, "the receive sequence number is not what strict key exchange says");
        }

        return true;
    }

    public bool DeliverToPeer()
    {
        if (Peer.IsClosed || Peer.IsInputPaused || !_toPeer.TryTake(Peer.Transport, out byte[]? packet, out _, out bool more))
        {
            return false;
        }

        Peer.Transport.ReceiveBytes(packet);
        if (more && !Peer.IsClosed && _toPeer.TryTake(Peer.Transport, out byte[]? rest, out _, out _))
        {
            Peer.Transport.ReceiveBytes(rest);
        }

        bool newKeys = false;
        while (Peer.Events.TryDequeue(out SshEvent? sshEvent))
        {
            // The peer's own questions are answered as an honest end would; the script has no say in them.
            switch (sshEvent)
            {
                case KeyExchangeCompleted:
                    newKeys = true;
                    Peer.IsEstablished = true;
                    break;
                case SignatureRequired signature when !Peer.IsClosed:
                    Peer.Transport.ProvideSignature(FuzzKeys.Sign(FuzzKeys.Host, signature.Algorithm, signature.Data));
                    break;
                case HostKeyVerificationRequired when !Peer.IsClosed:
                    Peer.Transport.AcceptHostKey();
                    break;
                default:
                    break;
            }
        }

        _toPeer.Count(newKeys, _strict);
        return true;
    }

    /// <summary>Everything that waits for the engine at once, whether it is ready or not.</summary>
    public void Push(Action<SshEvent> handle)
    {
        Flush();
        byte[] all = _toEngine.TakeAll();
        if (all.Length > 0 && !Closed)
        {
            _modelValid = false;
            Receive(all);
            ReadEvents(handle);
        }
    }

    /// <summary>When nothing is on a wire, each sender's sequence number is the number of packets it wrote.</summary>
    public void CheckQuiet()
    {
        if (!_modelValid || Closed || Peer.IsClosed || !Reading || !_toEngine.Empty || !_toPeer.Empty || Engine.Output.Length > 0)
        {
            return;
        }

        Require(_toPeer.Packets < 0 || Transport.SendSequence == _toPeer.Packets, "the send sequence number is not what strict key exchange says");
    }

    private static long MaxHeldInput => Limits.MaxBufferedBytes + (2L * MaxPacket);

    // One call may hand over any amount (after Push the wire can no longer cut packets), and what a pause or a close leaves
    // of it stays. Calls made while already over the bound add nothing to it.
    private void Receive(byte[] bytes)
    {
        if (InputOf(Transport).Length <= MaxHeldInput)
        {
            _handed = bytes.Length;
        }

        Engine.Receive(bytes, Now);
    }

    /// <summary>What one connection may hold, whatever the peer does.</summary>
    public void CheckMemory()
    {
        long output = (2L * Limits.MaxBufferedBytes) + (2L * MaxPacket) + 4096;
        Require(Transport.PendingOutputBytes <= output, "the output held is over its bound");
        Require(InputOf(Transport).Length <= MaxHeldInput + _handed, "the input held is over its bound");
        Require(Connection.ChargedBytes <= Limits.MaxBufferedBytes + ((long)Limits.MaxChannels * Limits.ChannelMaxPacketSize),
            "the channel data charged is over its bound");
        Require(Connection.ChannelCount <= Limits.MaxChannels, "there are more channels than the limit");
    }

    public void Dispose()
    {
        Engine.Dispose();
        Peer.Dispose();
    }

    private static SshAlgorithmPreferences Algorithms(SshRole role, string kex, string[] packing, string cipher, string? mac)
    {
        SshAlgorithmPreferences preferences = SshAlgorithms.Default(role) with
        {
            KeyExchange = [kex],
            Ciphers = [cipher],
            Compression = [.. packing],

            // Without strict key exchange these would not be negotiated at all, and the old path is worth reaching too.
            AllowTerrapinVulnerableModes = true,
        };
        return mac is null ? preferences : preferences with { Macs = [mac] };
    }

    private static SshServerEngineOptions ServerOptions(SshRole role, SshLimits limits, string kex, string[] packing, string cipher, string? mac) => new()
    {
        HostKeys = [new SshHostPublicKey(FuzzKeys.Host.PublicKey)],
        AuthenticationMethods = ["publickey", "password", "keyboard-interactive", "hostbased"],
        Algorithms = Algorithms(role, kex, packing, cipher, mac),
        Limits = limits,
    };

    private static SshClientEngineOptions ClientOptions(SshRole role, SshLimits limits, string kex, string[] packing, string cipher, string? mac) => new()
    {
        UserName = "fuzz",
        Credentials =
        [
            SshCredential.Password("password"), FuzzKeys.User, new SshKeyboardInteractiveCredential((_, _, _, _) => default), SshCredential.Password("second"),
        ],
        Algorithms = Algorithms(role, kex, packing, cipher, mac),
        Limits = limits,
    };

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_transport")]
    private static extern ref TransportLayer TransportOf(SshEngine engine);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_connection")]
    private static extern ref ConnectionLayer ConnectionOf(SshEngine engine);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_input")]
    private static extern ref ByteQueue InputOf(TransportLayer transport);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_discarding")]
    private static extern ref int DiscardingOf(TransportLayer transport);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_held")]
    private static extern ref ByteQueue HeldOf(TransportLayer transport);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_receiveProtector")]
    private static extern ref PacketProtector ProtectorOf(TransportLayer transport);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_pendingLength")]
    private static extern ref int PendingLengthOf(TransportLayer transport);

    /// <summary>One direction: the bytes on their way, cut into packets. The packet lengths are in the clear before the first
    /// NEWKEYS and with AES-GCM after it, so the wire is cut without keys.</summary>
    private sealed class Wire
    {
        private readonly List<byte> _bytes = [];
        private bool _identified;
        private bool _encrypted;

        /// <summary>Packets the receiver should have counted, or -1 once the model was given up.</summary>
        public long Packets { get; private set; }

        public bool Empty => _bytes.Count == 0;

        public void Add(ReadOnlySpan<byte> bytes)
        {
            foreach (byte value in bytes)
            {
                _bytes.Add(value);
            }

            Require(_bytes.Count < 8 << 20, "the two ends answer each other without end");
        }

        /// <summary>The next packet as <paramref name="receiver"/> will cut it. Where its length is encrypted only the receiver
        /// can read it, so the start is handed over first: <paramref name="more"/> says to take the rest once it has that.</summary>
        public bool TryTake(
            TransportLayer receiver, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? packet, out bool clear, out bool more)
        {
            more = false;
            packet = null;
            clear = !_encrypted && _identified;
            if (_bytes.Count == 0)
            {
                return false;
            }

            int length = _bytes.Count;
            if (!_identified)
            {
                int newline = _bytes.IndexOf((byte)'\n');
                length = newline < 0 ? length : newline + 1;
                _identified = true;
                Packets = -2; // the identification line is no packet
            }
            else if (ProtectorOf(receiver) is var protector && protector is not PlaintextProtector)
            {
                int held = InputOf(receiver).Length;
                int pending = PendingLengthOf(receiver);
                if (pending >= 0)
                {
                    length = Math.Clamp(4 + pending + protector.TagLength - held, 1, length);
                }
                else if (held < protector.LengthPrefixSize)
                {
                    length = Math.Min(protector.LengthPrefixSize - held, length);
                    more = length < _bytes.Count;
                }

                // Otherwise the receiver is swallowing a packet that failed, and takes whatever there is.
            }
            else if (_bytes.Count >= 4)
            {
                uint declared = ((uint)_bytes[0] << 24) | ((uint)_bytes[1] << 16) | ((uint)_bytes[2] << 8) | _bytes[3];
                long total = 4L + declared;
                if (total <= _bytes.Count)
                {
                    length = (int)total;
                }
            }

            packet = [.. _bytes.GetRange(0, length)];
            _bytes.RemoveRange(0, length);
            return true;
        }

        public byte[] TakeAll()
        {
            byte[] all = [.. _bytes];
            _bytes.Clear();
            return all;
        }

        public void Count(bool newKeys, bool strict)
        {
            if (Packets == -2)
            {
                Packets = 0;
                return;
            }

            Packets++;
            if (newKeys)
            {
                _encrypted = true;
                if (strict)
                {
                    Packets = 0;
                }
            }
        }
    }
}
