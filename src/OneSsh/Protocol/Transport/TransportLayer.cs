using System.Buffers.Binary;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Cryptography;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Transport;

/// <summary>What the transport needs from the engine beyond what every layer may ask.</summary>
internal interface ITransportHost : ILayerHost
{
    bool IsClosed { get; }

    bool IsInputPaused { get; }

    /// <summary>The events not yet read hold as much of the peer's data as they may: no more input is processed until they are
    /// read.</summary>
    bool IsEventQueueFull { get; }

    /// <summary>A packet of this many bytes, decompressed, was taken.</summary>
    void Processed(int payloadLength);

    /// <summary>The first key exchange starts.</summary>
    void BeginKeyExchange();

    /// <summary>The first key exchange is over: authentication starts, with the service request.</summary>
    void BeginAuthentication();

    /// <summary>Takes a payload numbered 5, 6 or 50 to 127. False when no layer knows the number.</summary>
    bool Dispatch(ReadOnlySpan<byte> payload);
}

/// <summary>The transport protocol (RFC 4253): identification, packets, key exchange and rekey, strict key exchange, extensions,
/// compression, keepalive and disconnect. It catches the failures of its own processing and of the layers it dispatches to and
/// closes the engine, so none leaves <c>Receive</c>.</summary>
internal sealed partial class TransportLayer : ProtocolLayer
{
    private const int MaxIdentificationLength = 255;  // RFC 4253 §4.2, including CR LF
    private const int MaxPreambleLineLength = 8192;
    private const int MinimumPacketLimit = 35000;     // RFC 4253 §6.1
    private const int MaxPeerText = 1024;

    // Far more than a handshake and authentication send, and all that a peer which has not authenticated can make us queue for it.
    private const int MaxUnauthenticatedOutput = 256 * 1024;

    private readonly ITransportHost _host;
    private readonly SshAlgorithmPreferences _algorithms;
    private readonly ByteQueue _input = new();
    private readonly ByteQueue _output = new();
    private readonly ByteQueue _held = new();
    private readonly int _maxPacketLength;

    private PacketProtector _receiveProtector = new PlaintextProtector();
    private PacketProtector _sendProtector = new PlaintextProtector();
    private PacketCompressor? _compressor;
    private PacketDecompressor? _decompressor;
    private uint _receiveSequence;
    private uint _sendSequence;
    private long _receivedBytes;
    private long _sentBytes;
    private long _sentData;          // of those, the packets carrying channel data
    private long _receivedPackets;
    private long _sentPackets;
    private int _pendingLength = -1;
    private int _discarding;            // bytes still to read before reporting a packet that failed
    private bool _wiped;
    private byte[] _ownIdentification = [];
    private byte[] _peerIdentification = [];
    private int _preambleLines;
    private bool _identified;
    private bool _endOfStream;
    private bool _sendBlocked = true;   // until our first NEWKEYS
    private bool _compressionAllowed;   // delayed compression: after authentication

    public TransportLayer(ITransportHost host, SshEngineOptions options)
        : base(host)
    {
        _host = host;
        Options = options;
        _algorithms = SshAlgorithms.Available(options.Algorithms);
        _maxPacketLength = Math.Clamp(options.Limits.MaxPacketLength, MinimumPacketLimit, LargestPacketLimit);
    }

    public SshEngineOptions Options { get; }

    public ReadOnlyMemory<byte> Output => _output.Written;

    // The most that writing a held message as a packet adds to it: packet and padding length (5), padding (19), tag (64) and
    // what compression may add (12). The keys it will be written with are not yet known.
    private const int HeldPacketOverhead = 100;

    private int _heldPackets;

    // Whatever SshLimits says, so that what is queued fits an array and its sizes an int, with room for one more message.
    internal const int MaxQueuedOutput = 1 << 30;
    private const int LargestPacketLimit = (1 << 30) - 1;

    /// <summary>Bytes queued for the peer. Messages waiting for a key exchange to finish count with what they may take on the
    /// wire, which for small ones is many times their own size.</summary>
    public int PendingOutputBytes =>
        (int)Math.Min(int.MaxValue, _output.Length + (long)_held.Length + ((long)_heldPackets * HeldPacketOverhead));

    public ReadOnlyMemory<byte> SessionId { get; private set; }

    public ReadOnlyMemory<byte> ServerHostKey { get; private set; }

    public string PeerIdentification { get; private set; } = string.Empty;

    public IReadOnlyList<string> ServerSignatureAlgorithms { get; private set; } = [];

    public bool IsAuthenticated { get; private set; }

    public bool PeerSupportsPing { get; private set; }

    public bool ServerSupportsHostBoundAuthentication { get; private set; }

    public void ConsumeOutput(int count) => _output.Consume(count);

    internal uint SendSequence => _sendSequence;

    internal uint ReceiveSequence => _receiveSequence;

    public void Start()
    {
        string version = Options.SoftwareVersion;
        if (version.Length is 0 or > 200 || version.AsSpan().ContainsAnyExceptInRange('!', '~') || version.Contains('-', StringComparison.Ordinal))
        {
            throw new ArgumentException("SoftwareVersion must be printable ASCII without spaces or minus signs.", nameof(Options));
        }

        _ownIdentification = Encoding.ASCII.GetBytes("SSH-2.0-" + version);
        _output.Append(_ownIdentification);
        _output.Append("\r\n"u8);
        _lastReceived = Host.Now;
    }

    public void ReceiveBytes(ReadOnlySpan<byte> data)
    {
        if (!data.IsEmpty)
        {
            _lastReceived = Host.Now;

            // While a question is pending nothing is consumed, so what a caller pushes anyway has to be bounded.
            long most = _host.IsInputPaused
                ? Math.Min((long)Host.Limits.MaxBufferedBytes + _maxPacketLength, Array.MaxLength)
                : Array.MaxLength;
            if ((long)_input.Length + data.Length > most)
            {
                Fail(new SshProtocolException(SshDisconnectReason.ProtocolError, "The peer sent too much while a decision was pending."));
                return;
            }

            _input.Append(data);
        }

        Run(ProcessInput);
    }

    public void ReceiveEndOfStream()
    {
        _endOfStream = true;
        Run(ProcessInput);
    }

    /// <summary>Not used: the transport reads packets from the byte stream.</summary>
    public override void Receive(ReadOnlySpan<byte> payload) => throw new InvalidOperationException("The transport reads bytes.");

    public void SendPayload(ReadOnlySpan<byte> payload)
    {
        if (_host.IsClosed || payload.IsEmpty)
        {
            return;
        }

        // A peer that stops reading must not make us grow without bound, and one that has not authenticated gets far less room.
        long limit = Math.Min((2L * Host.Limits.MaxBufferedBytes) + _maxPacketLength, MaxQueuedOutput);
        if (PendingOutputBytes > (IsAuthenticated ? limit : Math.Min(limit, MaxUnauthenticatedOutput)))
        {
            Fail(new SshProtocolException(SshDisconnectReason.ByApplication, "The peer is not reading; the output buffer is full."));
            return;
        }

        // RFC 4253 §7.1: during a key exchange only transport and key exchange messages may be sent.
        byte number = payload[0];
        if (_sendBlocked && (number is 5 or 6 || number >= 50))
        {
            Hold(payload);
            return;
        }

        WritePacket(payload);
        CheckRekey();
    }

    private void Hold(ReadOnlySpan<byte> payload)
    {
        BinaryPrimitives.WriteInt32BigEndian(_held.Append(4), payload.Length);
        _held.Append(payload);
        _heldPackets++;
    }

    public void SendDisconnect(SshDisconnectReason reason, string description)
    {
        if (_ownIdentification.Length == 0)
        {
            return;
        }

        if (description.Length > MaxPeerText)
        {
            description = description[..MaxPeerText];
        }

        using var writer = new SshWriter();
        new DisconnectMessage(reason == SshDisconnectReason.None ? SshDisconnectReason.ByApplication : reason,
            Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(description))).Write(writer);
        WritePacket(writer.Written);
    }

    /// <summary>Authentication succeeded.</summary>
    public void Authenticated() => IsAuthenticated = true;

    public void SendPing(ReadOnlySpan<byte> data)
    {
        if (!PeerSupportsPing || _host.IsClosed)
        {
            throw new InvalidOperationException("The peer did not advertise ping@openssh.com, or the connection is closed.");
        }

        using var writer = new SshWriter();
        new PingMessage(data.ToArray()).Write(writer);
        _pings++;

        // A ping waits for a key exchange to finish, like a connection message.
        if (_sendBlocked)
        {
            Hold(writer.Written);
        }
        else
        {
            SendPayload(writer.Written);
        }
    }

    // What marks our own pings as chaff: random, so that no ping of the application's is taken for one. Five bytes make the
    // message as long as channel data carrying one byte.
    private readonly byte[] _chaff = RandomNumberGenerator.GetBytes(5);

    public bool TrySendChaff()
    {
        // Nothing is queued behind a key exchange or for a peer that is not reading.
        if (!PeerSupportsPing || _host.IsClosed || _sendBlocked || _output.Length > ChaffBacklogLimit)
        {
            return false;
        }

        Span<byte> payload = stackalloc byte[10]; // Number, length, five bytes.
        payload[0] = (byte)SshMessageNumber.Ping;
        BinaryPrimitives.WriteUInt32BigEndian(payload[1..], (uint)_chaff.Length);
        _chaff.CopyTo(payload[5..]);
        SendPayload(payload);
        return true;
    }

    private const int ChaffBacklogLimit = 4096;

    /// <summary>True while keys, a shared secret or an ephemeral private key are held.</summary>
    internal bool HoldsKeyMaterial => _exchange is not null || _receiveProtector is not PlaintextProtector || _sendProtector is not PlaintextProtector;

    /// <summary>The connection closed: zeroes keys, the shared secret and ephemeral private keys. Nothing is protected or sent
    /// afterwards; what is already queued stays, to be flushed.</summary>
    public void Wipe()
    {
        _wiped = true;
        _exchange?.Dispose();
        _exchange = null;
        _receiveProtector.Dispose();
        _receiveProtector = new PlaintextProtector();
        _sendProtector.Dispose();
        _sendProtector = new PlaintextProtector();
        _compressor?.Dispose();
        _compressor = null;
        _decompressor?.Dispose();
        _decompressor = null;
    }

    public override void Dispose()
    {
        Wipe();
        _input.Dispose();
        _output.Dispose();
        _held.Dispose();
        base.Dispose();
    }

    // Turns every failure of processing into a disconnect with a reason code.
    private void Run(Action action)
    {
        try
        {
            action();
        }
        catch (SshException ex)
        {
            Fail(ex);
        }
        catch (Exception ex) when (ex is SshParseException or CryptographicException or InvalidDataException)
        {
            Fail(new SshProtocolException(SshDisconnectReason.ProtocolError, "Invalid data from the peer: " + ex.Message, ex));
        }
    }

    private void Fail(SshException error)
    {
        SshDisconnectReason reason = error switch
        {
            SshProtocolException protocol => protocol.Reason,
            SshNegotiationException => SshDisconnectReason.KeyExchangeFailed,
            SshHostKeyException => SshDisconnectReason.HostKeyNotVerifiable,
            _ => SshDisconnectReason.ByApplication,
        };

        // The description goes to the peer, so it says no more than the reason does.
        Host.Close(error, reason, error is SshProtocolException ? error.Message : reason.ToString());
    }

    private void ProcessInput()
    {
        // One read can hold thousands of packets, which compression can make each far larger than it was on the wire, so what is
        // turned into events between two reads of them is bounded; the rest waits as it arrived.
        while (!_host.IsClosed && !_host.IsInputPaused && !_host.IsEventQueueFull)
        {
            bool progressed = _identified ? ProcessPacket() : ProcessIdentification();
            if (!progressed)
            {
                break;
            }
        }

        if (_endOfStream && !_host.IsClosed && !_host.IsInputPaused && !_host.IsEventQueueFull)
        {
            Host.PeerClosed(new SshDisconnectedException(SshDisconnectReason.ConnectionLost, "the transport closed", byPeer: true));
        }
    }

    // RFC 4253 §4.2.
    private bool ProcessIdentification()
    {
        ReadOnlySpan<byte> unread = _input.Unread.Span;
        int newline = unread.IndexOf((byte)'\n');
        if ((newline < 0 ? unread.Length : newline + 1) > MaxPreambleLineLength)
        {
            throw Error("a line before the identification string is over the limit");
        }

        if (newline < 0)
        {
            return false;
        }

        ReadOnlySpan<byte> line = unread[..newline];
        if (line.EndsWith((byte)'\r'))
        {
            line = line[..^1];
        }

        if (!line.StartsWith("SSH-"u8))
        {
            // Only a server may send other lines first.
            if (Host.Role == SshRole.Server || ++_preambleLines > Host.Limits.MaxPreambleLines)
            {
                throw Error("the peer did not send an SSH identification string");
            }

            _input.Consume(newline + 1);
            return true;
        }

        if (newline + 1 > MaxIdentificationLength || line.Contains((byte)0))
        {
            throw Error("the identification string is over 255 bytes or holds a NUL");
        }

        // RFC 4253 §5.1: a server that also speaks version 1 says 1.99.
        if (!line.StartsWith("SSH-2.0-"u8) && !(Host.Role == SshRole.Client && line.StartsWith("SSH-1.99-"u8)))
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolVersionNotSupported, "The peer does not speak SSH 2.0.");
        }

        _peerIdentification = line.ToArray();
        PeerIdentification = Encoding.UTF8.GetString(line);
        _input.Consume(newline + 1);
        _identified = true;
        Host.Raise(new PeerIdentified(PeerIdentification));
        _host.BeginKeyExchange();
        StartFirstKeyExchange();
        return true;
    }

    // Reads on to a fixed number of bytes and only then reports the failure, so that where the connection ends says nothing
    // about what a length field decrypted to.
    private bool Discard()
    {
        int count = Math.Min(_input.Length, _discarding);
        _input.Consume(count);
        _discarding -= count;
        return _discarding > 0 ? count > 0 : throw IntegrityFailure();
    }

    private static SshProtocolException IntegrityFailure() => new(SshDisconnectReason.MacError, "A packet failed its integrity check.");

    private bool ProcessPacket()
    {
        if (_discarding > 0)
        {
            return Discard();
        }

        Span<byte> unread = _input.Unread.Span;
        int tag = _receiveProtector.TagLength;
        if (_pendingLength < 0)
        {
            if (unread.Length < _receiveProtector.LengthPrefixSize)
            {
                return false;
            }

            uint length = _receiveProtector.OpenLength(_receiveSequence, unread[.._receiveProtector.LengthPrefixSize]);
            int align = Math.Max(8, _receiveProtector.BlockSize);
            long aligned = _receiveProtector.LengthIsSeparate ? length : length + 4L;

            // Checked before anything is buffered for it: the length is not yet authenticated.
            if (length < 5 || length > _maxPacketLength || aligned % align != 0)
            {
                if (_receiveProtector.HidesLengthFailures)
                {
                    _discarding = 4 + _maxPacketLength + tag;
                    return Discard();
                }

                throw Error("a packet length is invalid or over the limit");
            }

            _pendingLength = (int)length;
        }

        int total = 4 + _pendingLength + tag;
        if (unread.Length < total)
        {
            return false;
        }

        Span<byte> packet = unread[..total];
        uint sequence = _receiveSequence;
        if (!_receiveProtector.Open(sequence, packet))
        {
            if (_receiveProtector.HidesLengthFailures)
            {
                _discarding = 4 + _maxPacketLength + tag;
                return Discard();
            }

            throw IntegrityFailure();
        }

        int padding = packet[4];
        int payloadLength = _pendingLength - 1 - padding;
        if (padding < 4 || payloadLength < 1)
        {
            throw Error("a packet has invalid padding");
        }

        _pendingLength = -1;
        _receiveSequence++;
        _receivedPackets++;
        _receivedBytes += total;
        _unanswered = 0;

        // draft-ietf-sshm-strict-kex §3.2: no wrap before the first key exchange is over.
        if (_receiveSequence == 0 && !_initialDone)
        {
            throw Error("the sequence number wrapped during the first key exchange");
        }

        ReadOnlySpan<byte> payload = packet.Slice(5, payloadLength);
        if (_decompressor is not null && !_decompressor.TryDecompress(payload, out payload))
        {
            throw new SshProtocolException(SshDisconnectReason.CompressionError, "A packet does not decompress within the limit.");
        }

        if (payload.IsEmpty)
        {
            throw Error("a packet has no payload");
        }

        byte number = payload[0];
        int taken = payload.Length;
        HandleMessage(payload, sequence);
        _host.Processed(taken);

        // An authentication message may hold a password: leave no plaintext of it behind.
        if (number is >= 50 and <= 79)
        {
            CryptographicOperations.ZeroMemory(packet);
            _decompressor?.Wipe();
        }

        if (_host.IsClosed)
        {
            return false;
        }

        _input.Consume(total);
        CheckRekey();
        return true;
    }

    // For a log line; more than that is no diagnostic.
    private static string Truncate(string text) => text.Length <= MaxPeerText
        ? text
        : text[..(char.IsHighSurrogate(text[MaxPeerText - 1]) ? MaxPeerText - 1 : MaxPeerText)];

    private void HandleMessage(ReadOnlySpan<byte> payload, uint sequence)
    {
        byte number = payload[0];
        var kind = (SshMessageNumber)number;
        if (kind == SshMessageNumber.Disconnect)
        {
            DisconnectMessage disconnect = DisconnectMessage.Read(payload);
            string description = disconnect.Description.Length > MaxPeerText ? disconnect.Description[..MaxPeerText] : disconnect.Description;
            Host.PeerClosed(new SshDisconnectedException(disconnect.Reason, description, byPeer: true));
            return;
        }

        bool extensionsAllowed = _extensionInfoNext;
        _extensionInfoNext = false;

        // Strict key exchange allows nothing else in the first key exchange.
        if (!_initialDone && _strict && number is not (20 or 21 or (>= 30 and <= 49)))
        {
            throw Error("a message that strict key exchange forbids arrived during the first key exchange");
        }

        // RFC 4253 §7.1: after its KEXINIT the peer may send no service or higher layer message until NEWKEYS.
        if (_exchange?.PeerInit is not null && (number is 5 or 6 or 7 || number >= 50) && number is not (192 or 193))
        {
            throw Error("a message that is not allowed during a key exchange arrived");
        }

        switch (number)
        {
            case 2:
                _ = IgnoreMessage.Read(payload);
                break;
            case 3:
                _ = UnimplementedMessage.Read(payload);
                break;
            case 4:
                DebugMessage debug = DebugMessage.Read(payload);
                Host.Raise(new DebugReceived(Truncate(debug.Message), debug.AlwaysDisplay));
                break;
            case 7:
                // RFC 8308 §2.4: first after NEWKEYS, or from a server during authentication.
                if (!extensionsAllowed && !(Host.Role == SshRole.Client && _initialDone && !IsAuthenticated))
                {
                    throw Error("SSH_MSG_EXT_INFO arrived at a point where it is not allowed");
                }

                HandleExtensions(ExtInfoMessage.Read(payload));
                break;
            case 20:
                HandleKexInit(payload, sequence);
                break;
            case 21:
                _ = NewKeysMessage.Read(payload);
                HandleNewKeys();
                break;
            case >= 30 and <= 49:
                HandleKeyExchangeMessage(payload);
                break;
            case 5 or 6 or (>= 50 and <= 127):
                if (!_host.Dispatch(payload))
                {
                    // RFC 4253 §11.4.
                    SendPayload(new UnimplementedMessage(sequence).ToPayload());
                }

                // RFC 4252 §5.1 and zlib@openssh.com: a client's compression starts with the packet after SSH_MSG_USERAUTH_SUCCESS.
                if (number == (byte)SshMessageNumber.UserAuthSuccess && Host.Role == SshRole.Client && !_host.IsClosed)
                {
                    StartDelayedCompression();
                }

                break;
            case 192:
                HandlePing(PingMessage.Read(payload));
                break;
            case 193:
                HandlePong(PongMessage.Read(payload));
                break;
            default:
                // RFC 4253 §11.4.
                SendPayload(new UnimplementedMessage(sequence).ToPayload());
                break;
        }
    }

    private void HandleExtensions(ExtInfoMessage message)
    {
        foreach (SshExtension extension in message.Extensions)
        {
            switch (extension.Name)
            {
                case "server-sig-algs" when Host.Role == SshRole.Client:
                    ServerSignatureAlgorithms = Encoding.ASCII.GetString(extension.Value.Span)
                        .Split(',', StringSplitOptions.RemoveEmptyEntries)
                        .Where(static name => name.Length <= Codec.MaxNameLength)
                        .Take(128)
                        .ToArray();
                    break;
                case "publickey-hostbound@openssh.com" when Host.Role == SshRole.Client:
                    ServerSupportsHostBoundAuthentication = extension.Value.Span.SequenceEqual("0"u8);
                    break;
                case "ping@openssh.com":
                    PeerSupportsPing = true;
                    break;
                default:
                    break; // RFC 8308 §2.5: unknown extensions are ignored.
            }
        }
    }

    // PROTOCOL §1.8: no reply before authentication, during a key exchange, or to a peer that is not reading.
    private void HandlePing(PingMessage ping)
    {
        if (IsAuthenticated && _exchange is null && _output.Length < Host.Limits.MaxBufferedBytes / 2)
        {
            SendPayload(new PongMessage(ping.Data).ToPayload());
        }
    }

    private void HandlePong(PongMessage pong)
    {
        // The answer to chaff is nobody's business.
        if (_pings > 0 && !pong.Data.Span.SequenceEqual(_chaff))
        {
            _pings--;
            Host.Raise(new PongReceived(pong.Data));
        }
    }

    private void StartDelayedCompression()
    {
        _compressionAllowed = true;
        if (_algorithmsInUse is { } inUse)
        {
            bool client = Host.Role == SshRole.Client;
            if ((client ? inUse.CompressionClientToServer : inUse.CompressionServerToClient) == "zlib@openssh.com")
            {
                _compressor ??= new PacketCompressor();
            }

            if ((client ? inUse.CompressionServerToClient : inUse.CompressionClientToServer) == "zlib@openssh.com")
            {
                _decompressor ??= NewDecompressor("zlib@openssh.com");
            }
        }
    }

    // The client starts compressing when SSH_MSG_USERAUTH_SUCCESS reaches it (draft-miller-secsh-compression-delayed §3), so what
    // it sent before that, a KEXINIT or NEWKEYS for instance, still arrives uncompressed after we sent the message.
    private PacketDecompressor NewDecompressor(string method) =>
        new(_maxPacketLength, awaitStream: Host.Role == SshRole.Server && method == "zlib@openssh.com");

    private void WritePacket(ReadOnlySpan<byte> payload)
    {
        if (_wiped)
        {
            return; // without keys a packet would leave unprotected
        }

        byte number = payload[0];
        if (_compressor is not null)
        {
            payload = _compressor.Compress(payload);
        }

        // RFC 4253 §6: at least four bytes of padding, to a multiple of the block size, and at least 16 bytes in all.
        int block = Math.Max(8, _sendProtector.BlockSize);
        int counted = (_sendProtector.LengthIsSeparate ? 1 : 5) + payload.Length;
        int padding = block - (counted % block);
        if (padding < 4)
        {
            padding += block;
        }

        while (5 + payload.Length + padding < 16)
        {
            padding += block;
        }

        int length = 1 + payload.Length + padding;
        int total = 4 + length + _sendProtector.TagLength;
        Span<byte> packet = _output.Append(total);
        BinaryPrimitives.WriteInt32BigEndian(packet, length);
        packet[4] = (byte)padding;
        payload.CopyTo(packet[5..]);
        RandomNumberGenerator.Fill(packet.Slice(5 + payload.Length, padding));
        _sendProtector.Seal(_sendSequence, packet);
        _sendSequence++;
        _sentPackets++;
        _sentBytes += total;
        if (number is (byte)SshMessageNumber.ChannelData or (byte)SshMessageNumber.ChannelExtendedData)
        {
            _sentData += total;
        }

        if (_sendSequence == 0 && !_initialDone)
        {
            throw Error("the sequence number wrapped during the first key exchange");
        }

        // zlib@openssh.com: a server's compression starts with the packet after SSH_MSG_USERAUTH_SUCCESS.
        if (number == (byte)SshMessageNumber.UserAuthSuccess && Host.Role == SshRole.Server)
        {
            StartDelayedCompression();
        }
    }

    private static SshProtocolException Error(string what) =>
        new(SshDisconnectReason.ProtocolError, "Protocol error: " + what + ".");
}
