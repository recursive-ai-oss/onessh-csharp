using System.Buffers.Binary;
using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Cryptography;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol.Authentication;

namespace RecursiveAI.OneSsh.Protocol.Transport;

// Key exchange, rekey, and the timers.
internal sealed partial class TransportLayer
{
    /// <summary>How long a KEXINIT waits for the peer's, when what we offer depends on whether the peer has strict key exchange.
    /// Peers normally send theirs at once; this only ends the wait for one that waits for ours.</summary>
    internal static readonly TimeSpan KexInitDelay = TimeSpan.FromSeconds(2);

    private const int MinimumRsaBits = 1024;                 // sshd_config(5) RequiredRSASize
    private const long MaxPacketsPerKey = 1L << 31;          // RFC 4344 §3.1
    private const int MaxRekeysBeforeAuthentication = 4;     // each costs a server a signature

    // A key exchange costs far more work than the bytes that ask for it. One the peer starts is free when enough traffic has
    // passed since the last; otherwise it is paid for from a budget that refills with time. Finite-field exchanges take some
    // 200 ms in managed code and the others a few milliseconds, hence two prices and two thresholds. With them, 1 MB from a
    // hostile peer that only asks for keys, padded or not, buys a few seconds of work at most. Data we send counts too, since a
    // peer that rekeys by volume asks because of it; for a cheap exchange it counts enough that a RekeyLimit of 16K stays free.
    private const long FreeFiniteFieldTraffic = 512 << 10; // OpenSSH set to 1M asks again after some 770 KiB
    private const long FreeTraffic = 4 << 10;
    private const int FiniteFieldSentShare = 16;             // what we send counts for less: the peer need not pay for it
    private const int SentShare = 2;                         // half, so 8 KiB sent: under what a RekeyLimit of 16K lets through
    private const double FiniteFieldPrice = 32;
    private const double RekeyBudget = 16 * FiniteFieldPrice;
    private const double RekeyRefillPerSecond = FiniteFieldPrice / 10;

    /// <summary>Client: the server's signature over the first exchange hash, which is the session identifier.</summary>
    public ReadOnlyMemory<byte> HostKeySignature { get; private set; }
    private const uint GroupMinimumBits = 2048;              // RFC 8270
    private const uint GroupMaximumBits = 8192;

    private int _pings;
    private Exchange? _exchange;
    private SshNegotiatedAlgorithms? _algorithmsInUse;
    private string? _initialHostKeyAlgorithm;
    private TimeSpan? _kexInitDue;
    private TimeSpan _keysSince;
    private TimeSpan? _exchangeDue;      // when a rekey must be over; null until time has been seen since it started
    private TimeSpan _lastReceived;
    private TimeSpan _lastKeepAlive;
    private int _unanswered;
    private int _rekeysBeforeAuthentication;
    private double _rekeyBudget = RekeyBudget;
    private TimeSpan _rekeyBudgetAt;
    private bool _initialDone;
    private bool _strict;
    private bool _peerWantsExtensions;
    private bool _extensionInfoNext;

    private enum Step
    {
        PeerKexInit,
        ClientGroup,
        ClientReply,
        ClientHostKeyDecision,
        ServerGroupRequest,
        ServerInit,
        ServerSignature,
        NewKeys,
    }

    public override TimeSpan? NextDeadline
    {
        get
        {
            TimeSpan? next = _kexInitDue;
            if (RekeyUnderWay() && (next is null || (_exchangeDue ?? Host.Now) < next))
            {
                // A command may have started the rekey long after the last time we were told: ask to be called, then count.
                next = _exchangeDue ?? Host.Now;
            }

            if (RekeyAt() is { } rekey && (next is null || rekey < next))
            {
                next = rekey;
            }

            if (KeepAliveAt() is { } keepAlive && (next is null || keepAlive < next))
            {
                next = keepAlive;
            }

            return next;
        }
    }

    private bool RekeyUnderWay() => _initialDone && _exchange is not null && Host.Limits.KeyExchangeTimeout > TimeSpan.Zero;

    public override void Advance() => Run(() =>
    {
        if (RekeyUnderWay())
        {
            _exchangeDue ??= TimeLimit.After(Host.Now, Host.Limits.KeyExchangeTimeout);
            if (_exchangeDue <= Host.Now)
            {
                throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The key exchange did not finish in time.");
            }
        }

        if (_kexInitDue <= Host.Now)
        {
            SendKexInit(null, waitedInVain: true);
        }

        if (RekeyAt() <= Host.Now)
        {
            SendKexInit(null);
        }

        if (KeepAliveAt() <= Host.Now)
        {
            KeepAlive();
        }
    });

    public void RequestKeyExchange()
    {
        if (!_initialDone || _host.IsClosed)
        {
            throw new InvalidOperationException("A new key exchange needs an established connection.");
        }

        if (_exchange is null)
        {
            Run(() => SendKexInit(null));
        }
    }

    public void AcceptHostKey()
    {
        Exchange exchange = Pending(Step.ClientHostKeyDecision, "No host key is waiting for a decision.");
        Run(() => SendNewKeys(exchange));
        Host.ResumeInput();
    }

    public void RejectHostKey(SshHostKeyException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        _ = Pending(Step.ClientHostKeyDecision, "No host key is waiting for a decision.");
        Host.ResumeInput();
        Fail(error);
    }

    public void ProvideSignature(ReadOnlySpan<byte> signatureBlob)
    {
        Exchange exchange = Pending(Step.ServerSignature, "No host key signature is wanted.");
        byte[] signature = signatureBlob.ToArray();
        Run(() =>
        {
            ReadOnlyMemory<byte> serverValue = exchange.ServerValue;
            ISshMessage reply = exchange.Method!.Format switch
            {
                KexWireFormat.Ecdh => new KexEcdhReplyMessage(ServerHostKey, serverValue, signature),
                KexWireFormat.DiffieHellman => new KexDhReplyMessage(ServerHostKey, serverValue, signature),
                _ => new KexDhGexReplyMessage(ServerHostKey, serverValue, signature),
            };
            SendPayload(reply.ToPayload());
            SendNewKeys(exchange);
        });
        Host.ResumeInput();
    }

    public void FailSignature()
    {
        _ = Pending(Step.ServerSignature, "No host key signature is wanted.");
        Host.ResumeInput();
        Fail(new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The host key could not sign the key exchange."));
    }

    private Exchange Pending(Step step, string message) =>
        _exchange is { } exchange && exchange.Step == step && !_host.IsClosed ? exchange : throw new InvalidOperationException(message);

    private TimeSpan? RekeyAt()
    {
        TimeSpan interval = Host.Limits.RekeyInterval;
        return _initialDone && _exchange is null && interval > TimeSpan.Zero ? TimeLimit.After(_keysSince, interval) : null;
    }

    private TimeSpan? KeepAliveAt()
    {
        TimeSpan interval = Host.Limits.KeepAliveInterval;
        return IsAuthenticated && interval > TimeSpan.Zero
            ? TimeLimit.After(_lastReceived > _lastKeepAlive ? _lastReceived : _lastKeepAlive, interval)
            : null;
    }

    private void KeepAlive()
    {
        _lastKeepAlive = Host.Now;
        if (_unanswered >= Host.Limits.KeepAliveCountMax)
        {
            Host.Close(new SshDisconnectedException(SshDisconnectReason.ConnectionLost, "no reply to keepalives", byPeer: false),
                SshDisconnectReason.ConnectionLost, "keepalive timeout");
        }
        else
        {
            // Only the connection protocol can ask for a reply that every peer gives; it also consumes it.
            _unanswered++;
            Host.SendKeepAlive();
        }
    }

    private void CheckRekey()
    {
        if (!_initialDone || _exchange is not null || _host.IsClosed)
        {
            return;
        }

        if (_sentBytes >= ByteLimit(SendCipher) || _receivedBytes >= ByteLimit(ReceiveCipher)
            || _sentPackets >= MaxPacketsPerKey || _receivedPackets >= MaxPacketsPerKey)
        {
            SendKexInit(null);
        }
    }

    private string? SendCipher => Host.Role == SshRole.Client ? _algorithmsInUse?.CipherClientToServer : _algorithmsInUse?.CipherServerToClient;

    private string? ReceiveCipher => Host.Role == SshRole.Client ? _algorithmsInUse?.CipherServerToClient : _algorithmsInUse?.CipherClientToServer;

    // RFC 4344 §3.2: ciphers with 64-bit blocks need new keys far sooner.
    private long ByteLimit(string? cipher) =>
        Host.Limits.RekeyAfterBytes ?? (cipher == "3des-cbc" ? 64L << 20 : 1L << 30);

    private void StartFirstKeyExchange()
    {
        // Without knowing whether the peer has strict key exchange we cannot tell what may be offered, so wait for its KEXINIT.
        // A peer running this library has it, and waits the same way.
        if (!_algorithms.AllowTerrapinVulnerableModes && Negotiation.HasTerrapinModes(_algorithms)
            && !PeerIdentification.StartsWith("SSH-2.0-OneSsh", StringComparison.Ordinal))
        {
            _kexInitDue = Host.Now + KexInitDelay;
        }
        else
        {
            SendKexInit(null);
        }
    }

    private Exchange SendKexInit(KexInitMessage? peer, bool waitedInVain = false)
    {
        _kexInitDue = null;
        if (_exchange is { } started)
        {
            return started;
        }

        SshAlgorithmPreferences offer = _algorithms;
        if (Host.Role == SshRole.Server)
        {
            var keys = ((SshServerEngineOptions)Options).HostKeys;
            offer = offer with { HostKey = offer.HostKey.RemoveAll(algorithm => !keys.Any(key => Fits(key, algorithm))) };
        }
        else if (_initialHostKeyAlgorithm is { } first && offer.HostKey.Contains(first))
        {
            // A rekey asks for the same host key again.
            offer = offer with { HostKey = offer.HostKey.Remove(first).Insert(0, first) };
        }

        bool peerStrict = _initialDone ? _strict : peer is not null && Negotiation.IsStrict(peer, Host.Role);
        if ((_initialDone || peer is not null) && !peerStrict && !_algorithms.AllowTerrapinVulnerableModes)
        {
            offer = Negotiation.TerrapinSafe(offer, peer, Host.Role);
        }

        // The peer's KEXINIT never came, so nothing can be left out for it. Listing ChaCha20-Poly1305 last lets a client without
        // a filtered offer still arrive at another cipher; what is selected is checked against the protection as always.
        if (waitedInVain && offer.Ciphers.Contains(Negotiation.ChaCha))
        {
            offer = offer with { Ciphers = offer.Ciphers.Remove(Negotiation.ChaCha).Add(Negotiation.ChaCha) };
        }

        IReadOnlyList<string> kex = offer.KeyExchange;
        if (!_initialDone)
        {
            bool client = Host.Role == SshRole.Client;
            kex = [.. kex, client ? Negotiation.ExtInfoClient : Negotiation.ExtInfoServer];
            if (Options.OfferStrictKeyExchange)
            {
                kex = [.. kex, client ? Negotiation.StrictClient : Negotiation.StrictServer,
                    client ? Negotiation.StrictClientOpenSsh : Negotiation.StrictServerOpenSsh];
            }
        }

        var message = new KexInitMessage
        {
            Cookie = RandomNumberGenerator.GetBytes(KexInitMessage.CookieLength),
            KeyExchangeAlgorithms = kex,
            ServerHostKeyAlgorithms = offer.HostKey,
            EncryptionClientToServer = offer.Ciphers,
            EncryptionServerToClient = offer.Ciphers,
            MacClientToServer = offer.Macs,
            MacServerToClient = offer.Macs,
            CompressionClientToServer = offer.Compression,
            CompressionServerToClient = offer.Compression,
        };
        var exchange = new Exchange(message, message.ToPayload()) { SentWithoutPeer = waitedInVain };
        _exchangeDue = null;
        _exchange = exchange;
        _sendBlocked = true;
        WritePacket(exchange.OwnPayload);
        return exchange;
    }

    private void HandleKexInit(ReadOnlySpan<byte> payload, uint sequence)
    {
        if (_exchange?.PeerInit is not null)
        {
            throw Error("a second SSH_MSG_KEXINIT arrived during a key exchange");
        }

        KexInitMessage peer = KexInitMessage.Read(payload);
        if (!_initialDone)
        {
            _strict = Options.OfferStrictKeyExchange && Negotiation.IsStrict(peer, Host.Role);

            // draft-ietf-sshm-strict-kex §3.2: KEXINIT must have been the first packet.
            if (_strict && sequence != 0)
            {
                throw Error("strict key exchange requires SSH_MSG_KEXINIT to be the first packet");
            }

            _peerWantsExtensions = peer.KeyExchangeAlgorithms.Contains(
                Host.Role == SshRole.Client ? Negotiation.ExtInfoServer : Negotiation.ExtInfoClient);
        }

        // A peer asking for new keys over and over before it has authenticated is only making us work.
        if (Host.Role == SshRole.Server && _initialDone && !IsAuthenticated && _exchange is null
            && ++_rekeysBeforeAuthentication > MaxRekeysBeforeAuthentication)
        {
            throw Error("too many key exchanges before authentication");
        }

        bool askedByPeer = _initialDone && _exchange is null;
        Exchange exchange = SendKexInit(peer);
        exchange.PeerInit = peer;
        exchange.PeerPayload = payload.ToArray();

        bool protect = !_strict && !_algorithms.AllowTerrapinVulnerableModes;
        SshNegotiatedAlgorithms chosen = Negotiation.Negotiate(Host.Role, exchange.Own, peer, _algorithms, protect, _strict, exchange.SentWithoutPeer);
        exchange.Algorithms = chosen;
        exchange.Method = KeyExchangeMethod.Create(chosen.KeyExchange);
        if (askedByPeer)
        {
            ChargeForExchange(exchange.Method.Format != KexWireFormat.Ecdh);
        }

        // RFC 4253 §7: a guessed packet that guessed wrong is ignored.
        exchange.SkipGuess = peer.FirstKexPacketFollows
            && (Preferred(peer.KeyExchangeAlgorithms) != Preferred(exchange.Own.KeyExchangeAlgorithms)
                || Preferred(peer.ServerHostKeyAlgorithms) != Preferred(exchange.Own.ServerHostKeyAlgorithms));

        if (Host.Role == SshRole.Server)
        {
            exchange.Step = exchange.Method.Format == KexWireFormat.GroupExchange ? Step.ServerGroupRequest : Step.ServerInit;
        }
        else if (exchange.Method.Format == KexWireFormat.GroupExchange)
        {
            // A larger group when the derived keys are longer than 256 bits.
            exchange.RequestedBits = LongestKey(chosen) > 32 ? 4096u : 3072u;
            SendPayload(new KexDhGexRequestMessage(GroupMinimumBits, exchange.RequestedBits, GroupMaximumBits).ToPayload());
            exchange.Step = Step.ClientGroup;
        }
        else
        {
            exchange.Client = exchange.Method.CreateClient();
            ReadOnlyMemory<byte> value = exchange.Client.PublicKey;
            ISshMessage init = exchange.Method.Format == KexWireFormat.Ecdh ? new KexEcdhInitMessage(value) : new KexDhInitMessage(value);
            SendPayload(init.ToPayload());
            exchange.Step = Step.ClientReply;
        }
    }

    private void ChargeForExchange(bool finiteField)
    {
        _rekeyBudget = Math.Min(RekeyBudget, _rekeyBudget + (Math.Max(0, (Host.Now - _rekeyBudgetAt).TotalSeconds) * RekeyRefillPerSecond));
        _rekeyBudgetAt = Host.Now;
        if (_receivedBytes + (_sentData / (finiteField ? FiniteFieldSentShare : SentShare)) >= (finiteField ? FreeFiniteFieldTraffic : FreeTraffic))
        {
            return;
        }

        _rekeyBudget -= finiteField ? FiniteFieldPrice : 1;
        if (_rekeyBudget < 0)
        {
            throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, finiteField
                ? "The peer asked for new keys too often, with too little traffic in between, for finite-field Diffie-Hellman. "
                    + "Raise its RekeyLimit, or use an elliptic-curve or hybrid key exchange."
                : "The peer asked for new keys too often, with too little traffic in between. Raise its RekeyLimit.");
        }
    }

    private static string? Preferred(IReadOnlyList<string> names) => names.Count == 0 ? null : names[0];

    private void HandleKeyExchangeMessage(ReadOnlySpan<byte> payload)
    {
        if (_exchange is not { PeerInit: not null } exchange)
        {
            throw Error("a key exchange message arrived without a key exchange");
        }

        if (exchange.SkipGuess)
        {
            exchange.SkipGuess = false;
            return;
        }

        var number = (SshMessageNumber)payload[0];
        KexWireFormat format = exchange.Method!.Format;
        switch (exchange.Step)
        {
            case Step.ServerGroupRequest:
                HandleGroupRequest(exchange, payload);
                break;
            case Step.ServerInit when format == KexWireFormat.Ecdh:
                Respond(exchange, KexEcdhInitMessage.Read(payload).ClientPublicKey);
                break;
            case Step.ServerInit when format == KexWireFormat.DiffieHellman:
                Respond(exchange, KexDhInitMessage.Read(payload).E);
                break;
            case Step.ServerInit:
                Respond(exchange, KexDhGexInitMessage.Read(payload).E);
                break;
            case Step.ClientGroup:
                HandleGroup(exchange, KexDhGexGroupMessage.Read(payload));
                break;
            case Step.ClientReply when format == KexWireFormat.Ecdh:
                KexEcdhReplyMessage ecdh = KexEcdhReplyMessage.Read(payload);
                Complete(exchange, ecdh.HostKey, ecdh.ServerPublicKey, ecdh.Signature);
                break;
            case Step.ClientReply when format == KexWireFormat.DiffieHellman:
                KexDhReplyMessage dh = KexDhReplyMessage.Read(payload);
                Complete(exchange, dh.HostKey, dh.F, dh.Signature);
                break;
            case Step.ClientReply:
                KexDhGexReplyMessage group = KexDhGexReplyMessage.Read(payload);
                Complete(exchange, group.HostKey, group.F, group.Signature);
                break;
            default:
                throw Error($"key exchange message {(byte)number} arrived out of order");
        }
    }

    private void HandleGroupRequest(Exchange exchange, ReadOnlySpan<byte> payload)
    {
        uint minimum = GroupMinimumBits, maximum = GroupMaximumBits, preferred;
        if (payload[0] == (byte)SshMessageNumber.KexDhGexRequestOld)
        {
            preferred = KexDhGexRequestOldMessage.Read(payload).Preferred;
            exchange.GroupRequest = [preferred];
        }
        else
        {
            KexDhGexRequestMessage request = KexDhGexRequestMessage.Read(payload);
            exchange.GroupRequest = [request.Minimum, request.Preferred, request.Maximum];
            (minimum, preferred, maximum) = (Math.Max(request.Minimum, GroupMinimumBits), request.Preferred, Math.Min(request.Maximum, GroupMaximumBits));
        }

        exchange.Group = GroupExchangeMethod.Choose(minimum, preferred, maximum)
            ?? throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "No group of an accepted size fits the client's request.");
        SendPayload(new KexDhGexGroupMessage(exchange.Group.Prime, exchange.Group.Generator).ToPayload());
        exchange.Step = Step.ServerInit;
    }

    private void HandleGroup(Exchange exchange, KexDhGexGroupMessage message)
    {
        ReadOnlySpan<byte> prime = message.Prime.Span;
        long bits = prime.IsEmpty ? 0 : ((prime.Length - 1) * 8L) + (32 - int.LeadingZeroCount(prime[0]));
        if (bits < GroupMinimumBits || bits > GroupMaximumBits)
        {
            throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The server's group is outside the requested size.");
        }

        exchange.GroupRequest = [GroupMinimumBits, exchange.RequestedBits, GroupMaximumBits];
        exchange.Group = new DhGroup(message.Prime, message.Generator);
        exchange.Client = exchange.Method!.CreateClient(exchange.Group);
        SendPayload(new KexDhGexInitMessage(exchange.Client.PublicKey).ToPayload());
        exchange.Step = Step.ClientReply;
    }

    // Server: the client's value arrived.
    private void Respond(Exchange exchange, ReadOnlyMemory<byte> clientValue)
    {
        string algorithm = exchange.Algorithms!.HostKey;
        SshHostPublicKey hostKey = ((SshServerEngineOptions)Options).HostKeys.First(key => Fits(key, algorithm));
        ServerHostKey = IsCertificate(algorithm) ? hostKey.Certificate!.Blob : hostKey.PublicKey.Blob;

        exchange.Server = exchange.Method!.CreateServer(exchange.Group);
        using var secret = new SshWriter();
        if (!exchange.Server.TryRespond(clientValue.Span, out byte[] serverValue, secret))
        {
            throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The client's key exchange value is invalid.");
        }

        exchange.ServerValue = serverValue;
        SetSecrets(exchange, secret.Written, ServerHostKey.Span, clientValue.Span, serverValue);
        exchange.Step = Step.ServerSignature;
        Host.PauseInput();
        Host.Raise(new SignatureRequired(hostKey.PublicKey.Blob, SshSignatures.BaseAlgorithm(algorithm), exchange.Hash, null));
    }

    // Client: the server's reply arrived.
    private void Complete(Exchange exchange, ReadOnlyMemory<byte> hostKeyBlob, ReadOnlyMemory<byte> serverValue, ReadOnlyMemory<byte> signature)
    {
        string algorithm = exchange.Algorithms!.HostKey;
        if (_initialDone && !hostKeyBlob.Span.SequenceEqual(ServerHostKey.Span))
        {
            throw new SshProtocolException(SshDisconnectReason.HostKeyNotVerifiable, "The server changed its host key during the connection.");
        }

        SshCertificate? certificate = null;
        SshPublicKey? hostKey;
        if (IsCertificate(algorithm))
        {
            certificate = SshCertificate.Parse(hostKeyBlob.Span);
            hostKey = certificate.TypeName == SshSignatures.CertificateAlgorithm(certificate.PublicKey.TypeName) ? certificate.PublicKey : null;
        }
        else
        {
            hostKey = SshPublicKey.Parse(hostKeyBlob.Span);
        }

        if (hostKey is null || !SshSignatures.Fits(hostKey, SshSignatures.BaseAlgorithm(algorithm))
            || (hostKey.Type == SshKeyType.Rsa && hostKey.KeySizeBits < MinimumRsaBits))
        {
            throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The server's host key does not fit the negotiated algorithm.");
        }

        using var secret = new SshWriter();
        ReadOnlyMemory<byte> clientValue = exchange.Client!.PublicKey;
        if (!exchange.Client.TryComplete(serverValue.Span, secret))
        {
            throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The server's key exchange value is invalid.");
        }

        SetSecrets(exchange, secret.Written, hostKeyBlob.Span, clientValue.Span, serverValue.Span);
        if (!SshSignatures.Verify(hostKey, SshSignatures.BaseAlgorithm(algorithm), exchange.Hash, signature.Span))
        {
            throw new SshProtocolException(SshDisconnectReason.KeyExchangeFailed, "The server's signature over the key exchange is wrong.");
        }

        if (_initialDone)
        {
            SendNewKeys(exchange);
            return;
        }

        ServerHostKey = hostKeyBlob;
        HostKeySignature = signature.ToArray();
        _initialHostKeyAlgorithm = algorithm;
        exchange.Step = Step.ClientHostKeyDecision;
        Host.PauseInput();
        Host.Raise(new HostKeyVerificationRequired(hostKey, certificate, algorithm));
    }

    // RFC 4253 §8 and RFC 4419 §3: H = HASH(V_C || V_S || I_C || I_S || K_S || [group exchange] || e || f || K).
    private void SetSecrets(Exchange exchange, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> hostKey, ReadOnlySpan<byte> clientValue, ReadOnlySpan<byte> serverValue)
    {
        bool client = Host.Role == SshRole.Client;
        using var fields = new SshWriter();
        fields.WriteString(client ? _ownIdentification : _peerIdentification);
        fields.WriteString(client ? _peerIdentification : _ownIdentification);
        fields.WriteString(client ? exchange.OwnPayload : exchange.PeerPayload);
        fields.WriteString(client ? exchange.PeerPayload : exchange.OwnPayload);
        fields.WriteString(hostKey);
        if (exchange.Method!.Format == KexWireFormat.GroupExchange)
        {
            foreach (uint bits in exchange.GroupRequest)
            {
                fields.WriteUInt32(bits);
            }

            fields.WriteMpint(exchange.Group!.Prime.Span);
            fields.WriteMpint(exchange.Group.Generator.Span);
        }

        if (exchange.Method.Format == KexWireFormat.Ecdh)
        {
            fields.WriteString(clientValue);
            fields.WriteString(serverValue);
        }
        else
        {
            fields.WriteMpint(clientValue);
            fields.WriteMpint(serverValue);
        }

        exchange.Secret = secret.ToArray();
        exchange.Hash = Cryptography.ExchangeHash.Compute(exchange.Method.Hash, fields.Written, secret);
        if (SessionId.IsEmpty)
        {
            SessionId = exchange.Hash;
        }
    }

    // RFC 4253 §7.3: what follows our NEWKEYS uses the new keys.
    private void SendNewKeys(Exchange exchange)
    {
        if (_host.IsClosed)
        {
            return;
        }

        SshNegotiatedAlgorithms chosen = exchange.Algorithms!;
        bool client = Host.Role == SshRole.Client;
        PacketProtector send = CreateProtector(exchange, client, sending: true);
        exchange.Receive = CreateProtector(exchange, !client, sending: false);
        CryptographicOperations.ZeroMemory(exchange.Secret);

        WritePacket(new NewKeysMessage().ToPayload());
        _sendProtector.Dispose();
        _sendProtector = send;
        _sentBytes = _sentPackets = _sentData = 0;
        if (_strict)
        {
            _sendSequence = 0;
        }

        // RFC 4253 §6.2: compression starts afresh with each set of keys.
        _compressor?.Dispose();
        _compressor = Compresses(client ? chosen.CompressionClientToServer : chosen.CompressionServerToClient) ? new PacketCompressor() : null;
        _algorithmsInUse = chosen;
        exchange.Step = Step.NewKeys;

        // RFC 8308 §2.4: EXT_INFO is the packet right after the first NEWKEYS.
        if (!_initialDone && _peerWantsExtensions)
        {
            WritePacket(new ExtInfoMessage(OwnExtensions()).ToPayload());
        }

        _sendBlocked = false;
        FlushHeld();
    }

    private void HandleNewKeys()
    {
        if (_exchange is not { Step: Step.NewKeys, Receive: { } receive } exchange)
        {
            throw Error("SSH_MSG_NEWKEYS arrived out of order");
        }

        SshNegotiatedAlgorithms chosen = exchange.Algorithms!;
        bool client = Host.Role == SshRole.Client;
        _receiveProtector.Dispose();
        _receiveProtector = receive;
        exchange.Receive = null;
        _receivedBytes = _receivedPackets = 0;
        if (_strict)
        {
            _receiveSequence = 0;
        }

        _decompressor?.Dispose();
        string receiving = client ? chosen.CompressionServerToClient : chosen.CompressionClientToServer;
        _decompressor = Compresses(receiving) ? NewDecompressor(receiving) : null;

        bool initial = !_initialDone;
        _initialDone = true;
        _extensionInfoNext = initial;
        _keysSince = Host.Now;
        exchange.Dispose();
        _exchange = null;
        Host.Raise(new KeyExchangeCompleted(chosen, initial));
        if (initial)
        {
            _host.BeginAuthentication();
        }
    }

    private bool Compresses(string method) => method == "zlib" || (method == "zlib@openssh.com" && _compressionAllowed);

    private SshExtension[] OwnExtensions()
    {
        if (Host.Role == SshRole.Client)
        {
            return [new SshExtension("ext-info-in-auth@openssh.com", "0"u8.ToArray())];
        }

        IEnumerable<string> signatures = _algorithms.PublicKey.Where(static name => !IsCertificate(name));
        return
        [
            new SshExtension("server-sig-algs", System.Text.Encoding.ASCII.GetBytes(string.Join(',', signatures))),
            new SshExtension("ping@openssh.com", "0"u8.ToArray()),
            new SshExtension("publickey-hostbound@openssh.com", "0"u8.ToArray()),
        ];
    }

    private void FlushHeld()
    {
        while (!_sendBlocked && _held.Length > 0 && !_host.IsClosed)
        {
            ReadOnlySpan<byte> queued = _held.Unread.Span;
            int length = BinaryPrimitives.ReadInt32BigEndian(queued);
            WritePacket(queued.Slice(4, length));
            CryptographicOperations.ZeroMemory(_held.Unread.Span.Slice(4, length));
            _held.Consume(4 + length);
            _heldPackets--;
        }
    }

    // RFC 4253 §7.2.
    private PacketProtector CreateProtector(Exchange exchange, bool clientToServer, bool sending)
    {
        SshNegotiatedAlgorithms chosen = exchange.Algorithms!;
        CipherSpec cipher = CipherSpec.Find(clientToServer ? chosen.CipherClientToServer : chosen.CipherServerToClient)!.Value;
        string? macName = clientToServer ? chosen.MacClientToServer : chosen.MacServerToClient;
        MacSpec? mac = macName is null ? null : MacSpec.Find(macName);

        byte[] Derive(char letter, int length) => Cryptography.ExchangeHash.DeriveKey(
            exchange.Method!.Hash, exchange.Secret, exchange.Hash, letter, SessionId.Span, length);

        byte[] iv = Derive(clientToServer ? 'A' : 'B', cipher.IvLength);
        byte[] key = Derive(clientToServer ? 'C' : 'D', cipher.KeyLength);
        byte[] macKey = Derive(clientToServer ? 'E' : 'F', mac?.KeyLength ?? 0);
        try
        {
            return PacketProtectors.Create(cipher, mac, key, iv, macKey, sending);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(iv);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static int LongestKey(SshNegotiatedAlgorithms chosen)
    {
        int cipher = Math.Max(CipherSpec.Find(chosen.CipherClientToServer)!.Value.KeyLength, CipherSpec.Find(chosen.CipherServerToClient)!.Value.KeyLength);
        int mac = Math.Max(
            chosen.MacClientToServer is { } first ? MacSpec.Find(first)!.Value.KeyLength : 0,
            chosen.MacServerToClient is { } second ? MacSpec.Find(second)!.Value.KeyLength : 0);
        return Math.Max(cipher, mac);
    }

    private static bool IsCertificate(string algorithm) => algorithm.EndsWith("-cert-v01@openssh.com", StringComparison.Ordinal);

    // Whether a server host key can serve a host key algorithm.
    private static bool Fits(SshHostPublicKey key, string algorithm)
    {
        string name = SshSignatures.BaseAlgorithm(algorithm);
        return SshSignatures.Fits(key.PublicKey, name)
            && (!IsCertificate(algorithm) || key.Certificate?.TypeName == SshSignatures.CertificateAlgorithm(key.PublicKey.TypeName));
    }

    /// <summary>The state of one key exchange.</summary>
    private sealed class Exchange(KexInitMessage own, byte[] ownPayload) : IDisposable
    {
        public KexInitMessage Own { get; } = own;

        public byte[] OwnPayload { get; } = ownPayload;

        public KexInitMessage? PeerInit { get; set; }

        public byte[] PeerPayload { get; set; } = [];

        public Step Step { get; set; } = Step.PeerKexInit;

        public SshNegotiatedAlgorithms? Algorithms { get; set; }

        public KeyExchangeMethod? Method { get; set; }

        public bool SkipGuess { get; set; }

        /// <summary>Our KEXINIT went out after waiting in vain for the peer's.</summary>
        public bool SentWithoutPeer { get; init; }

        public ClientKeyExchange? Client { get; set; }

        public ServerKeyExchange? Server { get; set; }

        public uint RequestedBits { get; set; }

        public uint[] GroupRequest { get; set; } = [];

        public DhGroup? Group { get; set; }

        public byte[] ServerValue { get; set; } = [];

        public byte[] Secret { get; set; } = [];

        public byte[] Hash { get; set; } = [];

        public PacketProtector? Receive { get; set; }

        public void Dispose()
        {
            Client?.Dispose();
            Server?.Dispose();
            Receive?.Dispose();
            CryptographicOperations.ZeroMemory(Secret);
        }
    }
}
