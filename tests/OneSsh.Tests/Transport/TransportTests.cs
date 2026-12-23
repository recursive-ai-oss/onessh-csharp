using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Cryptography;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace OneSsh.Tests;

public class TransportTests
{
    private const byte Data = 94; // any message of the layers above

    private static string[] Available(Func<SshAlgorithmPreferences, IEnumerable<string>> pick) =>
        pick(SshAlgorithms.Available(SshAlgorithms.Legacy(SshRole.Client))).ToArray();

    public static TheoryData<string> KeyExchanges() => new([.. Available(a => a.KeyExchange), "mlkem768nistp256-sha256"]);

    public static TheoryData<string> Ciphers() => new(Available(a => a.Ciphers));

    public static TheoryData<string> Macs() => new(Available(a => a.Macs));

    private static SshAlgorithmPreferences With(SshAlgorithmPreferences set, string? kex = null, string? cipher = null, string? mac = null,
        string? hostKey = null, string? compression = null, bool allowTerrapin = false) => set with
    {
        KeyExchange = kex is null ? set.KeyExchange : [kex],
        Ciphers = cipher is null ? set.Ciphers : [cipher],
        Macs = mac is null ? set.Macs : [mac],
        HostKey = hostKey is null ? set.HostKey : [hostKey],
        Compression = compression is null ? set.Compression : [compression],
        AllowTerrapinVulnerableModes = allowTerrapin,
    };

    private static (TestPeer Client, TestPeer Server) Pair(string? kex = null, string? cipher = null, string? mac = null,
        string? hostKey = null, TestHostKey? key = null, string? compression = null, SshLimits? clientLimits = null,
        SshLimits? serverLimits = null, bool clientStrict = true, bool serverStrict = true, bool allowTerrapin = false)
    {
        SshAlgorithmPreferences Set(SshRole role) =>
            With(SshAlgorithms.Legacy(role), kex, cipher, mac, hostKey, compression, allowTerrapin);
        TestPeer client = TestPeer.Client(o => o with { Algorithms = Set(SshRole.Client), Limits = clientLimits ?? SshLimits.Default, OfferStrictKeyExchange = clientStrict });
        TestPeer server = TestPeer.Server(o => o with { Algorithms = Set(SshRole.Server), Limits = serverLimits ?? SshLimits.Default, OfferStrictKeyExchange = serverStrict }, key);
        return (client, server);
    }

    private static (TestPeer Client, TestPeer Server) Connected(string? kex = null, string? cipher = null, string? mac = null,
        string? compression = null, SshLimits? clientLimits = null, SshLimits? serverLimits = null)
    {
        (TestPeer client, TestPeer server) = Pair(kex, cipher, mac, compression: compression, clientLimits: clientLimits, serverLimits: serverLimits);
        Wire.Connect(client, server);
        AssertEstablished(client, server);
        return (client, server);
    }

    private static void AssertEstablished(TestPeer client, TestPeer server)
    {
        Assert.Null(client.Error);
        Assert.Null(server.Error);
        Assert.True(client.AuthenticationStarted);
        Assert.True(server.AuthenticationStarted);
        Assert.Equal(client.Events.OfType<KeyExchangeCompleted>().Last().Algorithms, server.Events.OfType<KeyExchangeCompleted>().Last().Algorithms);
        Assert.Equal(client.SessionId.ToArray(), server.SessionId.ToArray());
        Assert.Equal(client.ServerHostKey.ToArray(), server.ServerHostKey.ToArray());
    }

    private static byte[] Message(int index, int size = 64)
    {
        byte[] payload = new byte[size];
        payload[0] = Data;
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(1), index);
        return payload;
    }

    private static int[] Indexes(TestPeer peer) => peer.Dispatched.Select(p => BinaryPrimitives.ReadInt32BigEndian(p.AsSpan(1))).ToArray();

    private static void Exchange(TestPeer client, TestPeer server)
    {
        int up = server.Dispatched.Count, down = client.Dispatched.Count;
        for (int size = 5; size < 70; size++)
        {
            client.SendPayload(Message(size, size));
            server.SendPayload(Message(size, size));
        }

        client.SendPayload(Message(1, 32 * 1024));
        Wire.Pump(client, server);
        Assert.Null(client.Error);
        Assert.Null(server.Error);
        Assert.Equal(up + 66, server.Dispatched.Count);
        Assert.Equal(down + 65, client.Dispatched.Count);
    }

    [Theory]
    [MemberData(nameof(KeyExchanges))]
    public void EveryKeyExchangeConnects(string kex)
    {
        if (kex.StartsWith("mlkem768nistp", StringComparison.Ordinal) || kex.StartsWith("mlkem1024nistp", StringComparison.Ordinal))
        {
            Assert.SkipUnless(SshAlgorithms.IsAvailable(kex), "This platform's cryptographic module has no ML-KEM.");
        }

        (TestPeer client, TestPeer server) = Connected(kex: kex);
        Assert.Equal(kex, client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.KeyExchange);
        Exchange(client, server);
    }

    [Theory]
    [MemberData(nameof(Ciphers))]
    public void EveryCipherCarriesData(string cipher)
    {
        (TestPeer client, TestPeer server) = Connected(cipher: cipher, mac: "hmac-sha2-256");
        Assert.Equal(cipher, client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.CipherClientToServer);
        Exchange(client, server);
    }

    [Theory]
    [MemberData(nameof(Macs))]
    public void EveryMacCarriesData(string mac)
    {
        string cipher = SshAlgorithms.IsAvailable("aes128-ctr") ? "aes128-ctr" : "aes128-cbc";
        (TestPeer client, TestPeer server) = Connected(cipher: cipher, mac: mac);
        Assert.Equal(mac, client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.MacClientToServer);
        Exchange(client, server);
    }

    [Theory]
    [InlineData("ssh-ed25519")]
    [InlineData("ecdsa-sha2-nistp256")]
    [InlineData("ecdsa-sha2-nistp384")]
    [InlineData("ecdsa-sha2-nistp521")]
    [InlineData("rsa-sha2-256")]
    [InlineData("rsa-sha2-512")]
    [InlineData("ssh-rsa")]
    [InlineData("ssh-ed25519-cert-v01@openssh.com")]
    public void EveryHostKeyAlgorithmIsVerified(string algorithm)
    {
        TestHostKey key = algorithm switch
        {
            "ssh-ed25519" => TestHostKey.Ed25519Key(),
            "ssh-ed25519-cert-v01@openssh.com" => TestHostKey.Ed25519Certificate(),
            "ecdsa-sha2-nistp256" => TestHostKey.Ecdsa(256),
            "ecdsa-sha2-nistp384" => TestHostKey.Ecdsa(384),
            "ecdsa-sha2-nistp521" => TestHostKey.Ecdsa(521),
            _ => TestHostKey.Rsa(),
        };
        (TestPeer client, TestPeer server) = Pair(hostKey: algorithm, key: key);
        Wire.Connect(client, server);
        AssertEstablished(client, server);
        HostKeyVerificationRequired asked = client.Events.OfType<HostKeyVerificationRequired>().Single();
        Assert.Equal(algorithm, asked.Algorithm);
        Assert.Equal(key.PublicKey.Fingerprint, asked.HostKey.Fingerprint);
        Assert.Equal(key.Certificate is not null, asked.Certificate is not null);
    }

    [Fact]
    public void AWrongHostKeySignatureFails()
    {
        TestHostKey key = TestHostKey.Ed25519Key();
        (TestPeer client, TestPeer server) = Pair(key: key);
        server.AutoAnswer = false;
        Wire.Connect(client, server);
        SignatureRequired sign = server.Events.OfType<SignatureRequired>().Single();
        server.Transport.ProvideSignature(TestHostKey.Ed25519Key().Sign(sign.Data.Span, sign.Algorithm));
        Wire.Pump(client, server);
        Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(client.Error).Reason);
        Assert.Empty(client.Events.OfType<HostKeyVerificationRequired>());
    }

    [Fact]
    public void NothingIsSentBeforeTheHostKeyIsAccepted()
    {
        (TestPeer client, TestPeer server) = Pair();
        client.AutoAnswer = false;
        Wire.Connect(client, server);
        Assert.True(client.IsInputPaused);
        Assert.Empty(client.TakeOutput());
        client.Transport.RejectHostKey(new SshHostKeyUnknownException("h", 22, client.Events.OfType<HostKeyVerificationRequired>().Single().HostKey));
        Assert.IsType<SshHostKeyUnknownException>(client.Error);
        server.Receive(client.TakeOutput());
        Assert.Equal(SshDisconnectReason.HostKeyNotVerifiable, Assert.IsType<SshDisconnectedException>(server.Error).Reason);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void RekeyWhileDataFlowsLosesNothing(bool byClient, bool byServer)
    {
        (TestPeer client, TestPeer server) = Connected();
        byte[] sessionId = client.SessionId.ToArray();
        for (int round = 0; round < 3; round++)
        {
            client.SendPayload(Message(round * 4));
            server.SendPayload(Message(round * 4));
            if (byClient)
            {
                client.Transport.RequestKeyExchange();
            }

            if (byServer)
            {
                server.Transport.RequestKeyExchange();
            }

            // Held until the new keys are in place, or sent under the old ones by the side that has not heard yet.
            client.SendPayload(Message((round * 4) + 1));
            server.SendPayload(Message((round * 4) + 1));
            client.Receive(server.TakeOutput());
            client.SendPayload(Message((round * 4) + 2));
            server.Receive(client.TakeOutput());
            server.SendPayload(Message((round * 4) + 2));
            Wire.Pump(client, server);
            client.SendPayload(Message((round * 4) + 3));
            server.SendPayload(Message((round * 4) + 3));
            Wire.Pump(client, server);
        }

        Assert.Null(client.Error);
        Assert.Null(server.Error);
        Assert.Equal(4, client.Exchanges);
        Assert.Equal(4, server.Exchanges);
        Assert.Equal(Enumerable.Range(0, 12), Indexes(client));
        Assert.Equal(Enumerable.Range(0, 12), Indexes(server));
        Assert.Equal(sessionId, client.SessionId.ToArray());
        Assert.Single(client.Events.OfType<HostKeyVerificationRequired>());
    }

    [Fact]
    public void RekeysByBytes()
    {
        var limits = new SshLimits { RekeyAfterBytes = 4096 };
        (TestPeer client, TestPeer server) = Connected(clientLimits: limits);
        client.Authenticate();
        server.Authenticate();
        for (int i = 0; i < 40; i++)
        {
            client.SendPayload(Message(i, 1000));
            Wire.Pump(client, server);
        }

        Assert.Null(client.Error);
        Assert.InRange(client.Exchanges, 8, 11);
        Assert.Equal(Enumerable.Range(0, 40), Indexes(server));

        // The other direction counts too.
        int before = client.Exchanges;
        for (int i = 0; i < 10; i++)
        {
            server.SendPayload(Message(i, 1000));
            Wire.Pump(client, server);
        }

        Assert.True(client.Exchanges > before);
    }

    [Fact]
    public void RekeysByTime()
    {
        var limits = new SshLimits { RekeyInterval = TimeSpan.FromMinutes(10) };
        (TestPeer client, TestPeer server) = Connected(clientLimits: new SshLimits { RekeyInterval = TimeSpan.Zero }, serverLimits: limits);
        Assert.Null(client.Transport.NextDeadline);
        Assert.Equal(TimeSpan.FromMinutes(10), server.Transport.NextDeadline);
        server.Advance(TimeSpan.FromMinutes(9));
        Wire.Pump(client, server);
        Assert.Equal(1, server.Exchanges);
        server.Advance(TimeSpan.FromMinutes(10));
        Wire.Pump(client, server);
        Assert.Equal(2, server.Exchanges);
        Assert.Equal(TimeSpan.FromMinutes(20), server.Transport.NextDeadline);
    }

    [Fact]
    public void StrictKeyExchangeResetsSequenceNumbers()
    {
        (TestPeer client, TestPeer server) = Connected();
        Assert.True(client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.StrictKeyExchange);

        // Sent since NEWKEYS: EXT_INFO, each way.
        Assert.Equal(1u, client.Transport.SendSequence);
        Assert.Equal(1u, client.Transport.ReceiveSequence);
        client.Transport.RequestKeyExchange();
        Wire.Pump(client, server);
        Assert.Equal(0u, client.Transport.SendSequence);
        Assert.Equal(0u, client.Transport.ReceiveSequence);
        Assert.Equal(0u, server.Transport.SendSequence);
        Assert.Equal(0u, server.Transport.ReceiveSequence);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void WithoutStrictKeyExchangeSequenceNumbersRun(bool clientStrict, bool serverStrict)
    {
        // Such a peer does not send this library's version string either.
        TestPeer client = TestPeer.Client(o => o with { OfferStrictKeyExchange = clientStrict, SoftwareVersion = clientStrict ? o.SoftwareVersion : "Old" });
        TestPeer server = TestPeer.Server(o => o with { OfferStrictKeyExchange = serverStrict, SoftwareVersion = serverStrict ? o.SoftwareVersion : "Old" });
        Wire.Connect(client, server);
        client.Advance(TimeSpan.FromSeconds(2));
        server.Advance(TimeSpan.FromSeconds(2));
        Wire.Pump(client, server);
        AssertEstablished(client, server);
        Assert.False(client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.StrictKeyExchange);
        Assert.Equal(4u, client.Transport.SendSequence);
        client.Transport.RequestKeyExchange();
        Wire.Pump(client, server);
        Assert.Equal(7u, client.Transport.SendSequence);
        Exchange(client, server);
    }

    // The Terrapin attack's first step: a harmless looking packet slipped into the unprotected exchange.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AnInjectedPacketInTheFirstKeyExchangeFailsClosed(bool beforeKexInit)
    {
        (TestPeer client, TestPeer server) = Pair();
        client.Start();
        server.Start();
        server.Receive(client.TakeOutput());
        client.Receive(server.TakeOutput());
        byte[] injected = Wire.Plain(new IgnoreMessage(ReadOnlyMemory<byte>.Empty));
        if (beforeKexInit)
        {
            server.Receive(injected);
            server.Receive(client.TakeOutput());
        }
        else
        {
            server.Receive(client.TakeOutput());
            server.Receive(injected);
        }

        Assert.Equal(SshDisconnectReason.ProtocolError, Assert.IsType<SshProtocolException>(server.Error).Reason);
        Assert.False(server.AuthenticationStarted);
    }

    private static (TestPeer Client, TestPeer Server) TerrapinPair(string[] macs, bool serverStrict, bool clientStrict, bool allow = false)
    {
        SshAlgorithmPreferences Set(SshRole role) => SshAlgorithms.Default(role) with
        {
            Ciphers = ["aes128-cbc"],
            Macs = [.. macs],
            AllowTerrapinVulnerableModes = allow,
        };

        // Not this library's version string, so that neither side assumes the other has strict key exchange.
        TestPeer client = TestPeer.Client(o => o with { Algorithms = Set(SshRole.Client), SoftwareVersion = "Old", OfferStrictKeyExchange = clientStrict });
        TestPeer server = TestPeer.Server(o => o with { Algorithms = Set(SshRole.Server), SoftwareVersion = "Old", OfferStrictKeyExchange = serverStrict });
        client.Start();
        server.Start();
        return (client, server);
    }

    private const string Etm = "hmac-sha2-256-etm@openssh.com";

    [Fact]
    public void APeerWithoutStrictKeyExchangeGetsNoCbcEncryptThenMac()
    {
        // The client sees the old server's KEXINIT before it sends its own.
        (TestPeer client, TestPeer server) = TerrapinPair([Etm, "hmac-sha2-256"], serverStrict: false, clientStrict: true);
        server.Receive(client.TakeOutput());
        client.Receive(server.TakeOutput());
        Assert.Empty(client.TakeOutput().Skip(100)); // still waiting
        server.Advance(TimeSpan.FromSeconds(2));
        Wire.Pump(client, server);
        AssertEstablished(client, server);
        Assert.Equal("hmac-sha2-256", client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.MacClientToServer);
    }

    [Fact]
    public void AServerFiltersForAClientWithoutStrictKeyExchange()
    {
        (TestPeer client, TestPeer server) = TerrapinPair([Etm, "hmac-sha2-256"], serverStrict: true, clientStrict: false);
        server.Receive(client.TakeOutput());
        client.Receive(server.TakeOutput());
        client.Advance(TimeSpan.FromSeconds(2));
        Wire.Pump(client, server);
        AssertEstablished(client, server);
        Assert.Equal("hmac-sha2-256", server.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.MacClientToServer);
        server.Transport.RequestKeyExchange();
        Wire.Pump(client, server);
        AssertEstablished(client, server);
        Assert.Equal(2, server.Exchanges);
    }

    [Fact]
    public void OnlyVulnerableModesInCommonIsATypedErrorThatNamesTheOptOut()
    {
        (TestPeer client, TestPeer server) = TerrapinPair([Etm], serverStrict: false, clientStrict: true);
        server.Receive(client.TakeOutput());
        client.Receive(server.TakeOutput());
        server.Advance(TimeSpan.FromSeconds(2));
        Wire.Pump(client, server);
        SshNegotiationException error = Assert.IsType<SshNegotiationException>(client.Error);
        Assert.True(error.BlockedByTerrapinProtection);
        Assert.Contains("AllowTerrapinVulnerableModes", error.Message, StringComparison.Ordinal);

        (client, server) = TerrapinPair([Etm], serverStrict: false, clientStrict: true, allow: true);
        Wire.Pump(client, server);
        AssertEstablished(client, server);
        Assert.Equal(Etm, client.Events.OfType<KeyExchangeCompleted>().Single().Algorithms.MacClientToServer);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheWaitForAPeersKexInitEnds(bool waitingClient)
    {
        (TestPeer client, TestPeer server) = TerrapinPair([Etm, "hmac-sha2-256"], serverStrict: true, clientStrict: true);
        TestPeer waiting = waitingClient ? client : server;
        TestPeer other = waitingClient ? server : client;
        waiting.Receive(other.TakeOutput());
        byte[] first = waiting.TakeOutput();
        Assert.Equal(TimeSpan.FromSeconds(2), waiting.Transport.NextDeadline);
        waiting.Advance(TimeSpan.FromSeconds(2));
        Assert.NotEmpty(waiting.Transport.Output.ToArray());
        other.Receive(first);
        Wire.Pump(client, server);
        AssertEstablished(client, server);
    }

    [Fact]
    public void NegotiationFailureListsThePeersOfferAndTheOptIn()
    {
        TestPeer client = TestPeer.Client();
        TestPeer server = TestPeer.Server(o => o with { Algorithms = With(SshAlgorithms.Legacy(SshRole.Server), cipher: "aes128-cbc") });
        Wire.Connect(client, server);
        SshNegotiationException error = Assert.IsType<SshNegotiationException>(client.Error);
        Assert.Equal(SshAlgorithmCategory.Cipher, error.Category);
        Assert.Equal(["aes128-cbc"], error.PeerOffer);
        Assert.Equal("aes128-cbc", error.OptIn);
        Assert.Contains("+aes128-cbc", error.Message, StringComparison.Ordinal);
        Assert.IsType<SshNegotiationException>(server.Error);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AGuessedKeyExchangePacketIsIgnoredOnlyWhenTheGuessIsWrong(bool wrong)
    {
        TestPeer server = TestPeer.Server(o => wrong ? o : o with { Algorithms = With(o.Algorithms, kex: "curve25519-sha256", hostKey: "ssh-ed25519") });
        server.AutoAnswer = false;
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.Receive(Wire.Plain(Wire.KexInit(["curve25519-sha256"], follows: true)));
        byte[] value = new byte[32];
        value[0] = 9;
        if (wrong)
        {
            server.Receive(Wire.Plain(new KexEcdhInitMessage(new byte[7])));
            Assert.Null(server.Error);
            Assert.Empty(server.Events.OfType<SignatureRequired>());
        }

        server.Receive(Wire.Plain(new KexEcdhInitMessage(value)));
        Assert.Single(server.Events.OfType<SignatureRequired>());
        Assert.Null(server.Error);
    }

    public static TheoryData<string, int> BadKeyExchangeValues() => new()
    {
        { "curve25519-sha256", 31 },
        { "curve25519-sha256", 32 },        // the all-zero point gives an all-zero secret
        { "ecdh-sha2-nistp256", 65 },
        { "mlkem768x25519-sha256", 1215 },
        { "mlkem768x25519-sha256", 1216 },
    };

    [Theory]
    [MemberData(nameof(BadKeyExchangeValues))]
    public void AnInvalidPublicValueFailsTheExchange(string kex, int length)
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.Receive(Wire.Plain(Wire.KexInit([kex])));
        byte[] value = new byte[length];
        if (length == 65)
        {
            value[0] = 4;
            value[^1] = 1;
        }

        server.Receive(Wire.Plain(new KexEcdhInitMessage(value)));
        Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(server.Error).Reason);
    }

    public static TheoryData<string, byte[]> OutOfPlaceMessages() => new()
    {
        { "NEWKEYS without keys", Wire.Plain(new NewKeysMessage()) },
        { "key exchange before KEXINIT", Wire.Plain(new KexEcdhInitMessage(new byte[32])) },
        { "service request before keys", Wire.Plain(new ServiceRequestMessage("ssh-userauth")) },
        { "service accept", Wire.Plain(new ServiceAcceptMessage("ssh-userauth")) },
        { "extensions before keys", Wire.Plain(new ExtInfoMessage([])) },
        { "authentication before keys", Wire.Plain(new byte[] { 50 }) },
        { "channel open before keys", Wire.Plain(new byte[] { 90 }) },
        { "malformed KEXINIT", Wire.Plain(new byte[] { 20, 1, 2 }) },
        { "empty payload", Wire.Plain(Array.Empty<byte>()) },
        { "huge length", new byte[] { 0x7F, 0xFF, 0xFF, 0xF8, 4, 2, 0, 0, 0, 0, 0, 0 } },
        { "unaligned length", new byte[] { 0, 0, 0, 13, 4, 2, 0, 0, 0, 0, 0, 0 } },
        { "tiny length", new byte[] { 0, 0, 0, 4, 4, 2, 0, 0 } },
        { "padding longer than the packet", new byte[] { 0, 0, 0, 12, 200, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
        { "too little padding", new byte[] { 0, 0, 0, 12, 3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
    };

    [Theory]
    [MemberData(nameof(OutOfPlaceMessages))]
    public void BadInputBeforeTheKeyExchangeDisconnects(string what, byte[] bytes)
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.TakeOutput();
        server.Receive(bytes);
        Assert.True(server.Error is SshProtocolException, what);
        Assert.NotEmpty(server.TakeOutput());
    }

    [Fact]
    public void ASecondKexInitDisconnects()
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        byte[] init = Wire.Plain(Wire.KexInit(["curve25519-sha256"]));
        server.Receive(init);
        server.Receive(init);
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Theory]
    [InlineData(7)]
    [InlineData(21)]
    [InlineData(30)]
    [InlineData(49)]
    public void OutOfPlaceTransportMessagesAfterTheKeyExchangeDisconnect(byte number)
    {
        (TestPeer client, TestPeer server) = Connected();
        byte[] payload = number switch
        {
            7 => new ExtInfoMessage([]).ToPayload(),
            _ => [number],
        };
        client.Authenticate();
        client.SendPayload(payload);
        Wire.Pump(client, server);
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void AnUnknownMessageIsAnsweredAndTheConnectionStays()
    {
        (TestPeer client, TestPeer server) = Connected();
        client.SendPayload([200, 1, 2, 3]);
        Wire.Pump(client, server);
        client.SendPayload(Message(1));
        Wire.Pump(client, server);
        Assert.Null(server.Error);
        Assert.Null(client.Error);
        Assert.Single(server.Dispatched);
    }

    [Theory]
    [InlineData("aes128-gcm@openssh.com", "hmac-sha2-256")]
    [InlineData("aes128-cbc", "hmac-sha2-256")]
    [InlineData("aes128-cbc", "hmac-sha2-256-etm@openssh.com")]
    public void AChangedByteFailsTheIntegrityCheck(string cipher, string mac)
    {
        (TestPeer client, TestPeer server) = Connected(cipher: cipher, mac: mac);
        client.SendPayload(Message(1));
        byte[] packet = client.TakeOutput();
        packet[^20] ^= 1;
        server.Receive(packet);
        if (cipher.EndsWith("-cbc", StringComparison.Ordinal) && !mac.EndsWith("-etm@openssh.com", StringComparison.Ordinal))
        {
            server.Receive(new byte[SshLimits.Default.MaxPacketLength + 64]); // reported only after a fixed number of bytes
        }

        Assert.Equal(SshDisconnectReason.MacError, Assert.IsType<SshProtocolException>(server.Error).Reason);
        Assert.Empty(server.Dispatched);
    }

    [Fact]
    public void EncryptedDataBeforeNewKeysDisconnects()
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.Receive(Wire.Plain(Wire.KexInit(["curve25519-sha256"])));
        byte[] value = new byte[32];
        value[0] = 9;
        server.Receive(Wire.Plain(new KexEcdhInitMessage(value)));
        Assert.Null(server.Error);
        byte[] noise = RandomNumberGenerator.GetBytes(64);
        noise[0] = 0x40; // a length far over the limit, as ciphertext almost always reads
        server.Receive(noise);
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void APacketOverTheLimitDisconnects()
    {
        (TestPeer client, TestPeer server) = Connected(serverLimits: new SshLimits { MaxPacketLength = 35000 });
        client.SendPayload(Message(1, 36000));
        server.Receive(client.TakeOutput().AsSpan(0, 64));
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void ManySmallPiecesArriveAsTheWhole()
    {
        (TestPeer client, TestPeer server) = Pair(cipher: "aes128-cbc", mac: "hmac-sha2-256");
        client.Start();
        server.Start();
        for (int i = 0; i < 1000; i++)
        {
            byte[] up = client.TakeOutput();
            byte[] down = server.TakeOutput();
            if (up.Length + down.Length == 0)
            {
                break;
            }

            foreach (byte b in up)
            {
                server.Receive([b]);
            }

            foreach (byte b in down)
            {
                client.Receive([b]);
            }
        }

        AssertEstablished(client, server);
    }

    [Fact]
    public void CompressionRoundTripsAcrossRekeys()
    {
        (TestPeer client, TestPeer server) = Connected(compression: "zlib");
        Exchange(client, server);
        client.Transport.RequestKeyExchange();
        Wire.Pump(client, server);
        Exchange(client, server);
        client.SendPayload(Message(1, 30000));
        Assert.True(client.Transport.Output.Length < 1000);
    }

    [Fact]
    public void DelayedCompressionStartsAfterAuthentication()
    {
        (TestPeer client, TestPeer server) = Connected(compression: "zlib@openssh.com");
        client.SendPayload(Message(1, 30000));
        Assert.True(client.Transport.Output.Length > 30000);
        Wire.Pump(client, server);
        server.SendPayload([(byte)SshMessageNumber.UserAuthSuccess]);
        Wire.Pump(client, server);
        client.SendPayload(Message(2, 30000));
        Assert.True(client.Transport.Output.Length < 1000);
        server.SendPayload(Message(3, 30000));
        Assert.True(server.Transport.Output.Length < 1000);
        Wire.Pump(client, server);
        client.Transport.RequestKeyExchange();
        Wire.Pump(client, server);
        Exchange(client, server);
    }

    [Fact]
    public void DecompressionOutputIsBounded()
    {
        (TestPeer client, TestPeer server) = Connected(compression: "zlib", serverLimits: new SshLimits { MaxPacketLength = 35000 });
        client.SendPayload(Message(1, 4 * 1024 * 1024));
        byte[] bomb = client.TakeOutput();
        Assert.True(bomb.Length < 35000);
        server.Receive(bomb);
        Assert.Equal(SshDisconnectReason.CompressionError, Assert.IsType<SshProtocolException>(server.Error).Reason);
        Assert.Empty(server.Dispatched);
    }

    [Fact]
    public void ExtensionsReachTheClient()
    {
        (TestPeer client, TestPeer server) = Connected();
        Assert.Contains("rsa-sha2-512", client.ServerSignatureAlgorithms);
        Assert.DoesNotContain(client.ServerSignatureAlgorithms, name => name.Contains("-cert-", StringComparison.Ordinal));
        Assert.True(client.Transport.PeerSupportsPing);
        Assert.True(client.ServerSupportsHostBoundAuthentication);
        Assert.False(server.ServerSupportsHostBoundAuthentication);
        client.Transport.SendPing([1, 2, 3]);
        Wire.Pump(client, server);
        Assert.Empty(client.Events.OfType<PongReceived>()); // not before authentication
        client.Authenticate();
        server.Authenticate();
        client.Transport.SendPing([4, 5]);
        Wire.Pump(client, server);
        Assert.Equal([4, 5], client.Events.OfType<PongReceived>().Single().Data.ToArray());
    }

    [Fact]
    public void ASilentPeerIsDroppedAfterUnansweredKeepalives()
    {
        var limits = new SshLimits { KeepAliveInterval = TimeSpan.FromSeconds(10), KeepAliveCountMax = 2 };
        (TestPeer client, TestPeer server) = Connected(clientLimits: limits);
        client.Authenticate();
        server.Authenticate();
        for (int i = 1; i <= 2; i++)
        {
            client.Advance(TimeSpan.FromSeconds(10 * i));
            Assert.Null(client.Error);
        }

        client.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(SshDisconnectReason.ConnectionLost, Assert.IsType<SshDisconnectedException>(client.Error).Reason);
        Assert.Equal(2, client.KeepAlives);
    }

    [Fact]
    public void AnAnsweringPeerStays()
    {
        var limits = new SshLimits { KeepAliveInterval = TimeSpan.FromSeconds(10), KeepAliveCountMax = 1 };
        (TestPeer client, TestPeer server) = Connected(clientLimits: limits);
        client.Authenticate();
        server.Authenticate();
        for (int i = 1; i < 10; i++)
        {
            client.Advance(TimeSpan.FromSeconds(10 * i));
            Wire.Pump(client, server);
            server.SendPayload([82]);
            Wire.Pump(client, server);
        }

        Assert.Null(client.Error);
        Assert.Equal(9, client.KeepAlives);
    }

    [Fact]
    public void AMessageNoLayerKnowsIsAnsweredAsUnimplemented()
    {
        (TestPeer client, TestPeer server) = Connected();
        uint before = server.Transport.SendSequence;
        client.SendPayload([101]);
        Wire.Pump(client, server);
        Assert.Equal(before + 1, server.Transport.SendSequence);
        Assert.Null(client.Error);
        Assert.Null(server.Error);
    }

    [Theory]
    [InlineData("SSH-1.5-old")]
    [InlineData("HELLO")]
    public void AServerRefusesAnythingButSsh2(string line)
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line(line));
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void AClientSkipsAPreambleWithinLimits()
    {
        TestPeer client = TestPeer.Client(o => o with { Limits = new SshLimits { MaxPreambleLines = 3 } });
        client.Start();
        client.Receive(Wire.Line("welcome"));
        client.Receive(Wire.Line("to the host"));
        client.Receive("SSH-1.99-old\n"u8);
        Assert.Equal("SSH-1.99-old", client.Events.OfType<PeerIdentified>().Single().Identification);

        client = TestPeer.Client(o => o with { Limits = new SshLimits { MaxPreambleLines = 3 } });
        client.Start();
        for (int i = 0; i < 4; i++)
        {
            client.Receive(Wire.Line("noise"));
        }

        Assert.IsType<SshProtocolException>(client.Error);

        client = TestPeer.Client();
        client.Start();
        client.Receive(new byte[9000]);
        Assert.IsType<SshProtocolException>(client.Error);

        client = TestPeer.Client();
        client.Start();
        client.Receive(Wire.Line("SSH-2.0-" + new string('x', 260)));
        Assert.IsType<SshProtocolException>(client.Error);
    }

    [Fact]
    public void ADisconnectFromThePeerIsReported()
    {
        (TestPeer client, TestPeer server) = Connected();
        server.Close(new SshDisconnectedException(SshDisconnectReason.ByApplication, "bye", byPeer: false), SshDisconnectReason.ByApplication, "bye");
        client.Receive(server.TakeOutput());
        SshDisconnectedException error = Assert.IsType<SshDisconnectedException>(client.Error);
        Assert.True(error.ByPeer);
        Assert.Equal("bye", error.Description);
    }

    [Fact]
    public void TheEndOfTheStreamClosesAfterWhatCameBeforeIt()
    {
        (TestPeer client, TestPeer server) = Connected();
        client.SendPayload(Message(1));
        server.Receive(client.TakeOutput());
        server.Transport.ReceiveEndOfStream();
        Assert.Single(server.Dispatched);
        Assert.Equal(SshDisconnectReason.ConnectionLost, Assert.IsType<SshDisconnectedException>(server.Error).Reason);
    }

    [Fact]
    public void InputPushedDuringADecisionIsBounded()
    {
        var limits = new SshLimits { MaxBufferedBytes = 1024, MaxPacketLength = 35000 };
        (TestPeer client, TestPeer server) = Pair(clientLimits: limits);
        client.AutoAnswer = false;
        Wire.Connect(client, server);
        client.Receive(new byte[20_000]);
        Assert.Null(client.Error);
        client.Receive(new byte[20_000]);
        Assert.IsType<SshProtocolException>(client.Error);
    }

    [Fact]
    public void APeerThatStopsReadingCannotGrowTheOutput()
    {
        var limits = new SshLimits { MaxBufferedBytes = 1024, MaxPacketLength = 35000 };
        (TestPeer client, TestPeer server) = Connected(serverLimits: limits);
        for (int i = 0; i < 2000 && server.Error is null; i++)
        {
            client.SendPayload([200]);
            server.Receive(client.TakeOutput());
        }

        Assert.IsType<SshProtocolException>(server.Error);
        Assert.InRange(server.Transport.Output.Length, 1, 50_000);
    }

    [Fact]
    public void AServerAllowsOnlyAFewKeyExchangesBeforeAuthentication()
    {
        (TestPeer client, TestPeer server) = Connected();
        for (int i = 0; i < 10 && server.Error is null; i++)
        {
            client.Transport.RequestKeyExchange();
            Wire.Pump(client, server);
        }

        Assert.IsType<SshProtocolException>(server.Error);
        Assert.Equal(5, server.Exchanges);
    }

    [Fact]
    public void ReceivingNothingIsHarmlessAtEveryPoint()
    {
        SshClientEngineOptions options = new() { UserName = "test", Algorithms = SshAlgorithms.Default(SshRole.Client) };
        using var engine = SshEngine.CreateClient(options);
        engine.Receive([], TimeSpan.Zero);
        engine.Start(TimeSpan.Zero);
        engine.Receive([], TimeSpan.Zero);
        engine.Receive(Wire.Line("SSH-2.0-script"), TimeSpan.Zero);
        engine.Receive([], TimeSpan.Zero);
        Assert.Equal(SshEnginePhase.KeyExchange, engine.Phase);

        (TestPeer client, TestPeer server) = Connected();
        int output = client.Transport.Output.Length;
        client.Receive([]);
        server.Receive([]);
        Assert.Equal(output, client.Transport.Output.Length);
        Assert.Null(client.Error);
        Assert.Null(server.Error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void DisconnectIsValidInEveryPhaseAfterStart(int phase)
    {
        using var engine = SshEngine.CreateClient(new SshClientEngineOptions { UserName = "test", Algorithms = SshAlgorithms.Default(SshRole.Client) });
        engine.Start(TimeSpan.Zero);
        if (phase == 1)
        {
            engine.Receive(Wire.Line("SSH-2.0-script"), TimeSpan.Zero);
        }

        if (phase > 1)
        {
            // Run the exchange until the engine asks about the host key.
            TestPeer server = TestPeer.Server();
            server.Start();
            for (int i = 0; i < 4 && !engine.IsInputPaused; i++)
            {
                server.Receive(engine.Output.Span);
                engine.ConsumeOutput(engine.Output.Length);
                engine.Receive(server.TakeOutput(), TimeSpan.Zero);
            }

            Assert.True(engine.IsInputPaused);
        }

        engine.Disconnect();
        engine.Disconnect();
        Assert.Equal(SshEnginePhase.Closed, engine.Phase);
        Assert.False(engine.Output.IsEmpty);
        Assert.True(engine.TryReadEvent(out SshEvent? first));
        while (first is not ConnectionClosed && engine.TryReadEvent(out first))
        {
        }

        Assert.IsType<ConnectionClosed>(first);
        engine.Receive([], TimeSpan.Zero);
    }

    [Fact]
    public void DisconnectIsValidDuringARekeyAndWithCompression()
    {
        (TestPeer client, TestPeer server) = Connected(compression: "zlib");
        client.Transport.RequestKeyExchange();
        client.Close(new SshDisconnectedException(SshDisconnectReason.ByApplication, "x", byPeer: false), SshDisconnectReason.ByApplication, "x");
        server.Receive(client.TakeOutput());
        Assert.Equal(SshDisconnectReason.ByApplication, Assert.IsType<SshDisconnectedException>(server.Error).Reason);
    }

    [Fact]
    public void NothingIsDispatchedWhileADecisionIsPending()
    {
        (TestPeer client, TestPeer server) = Connected();
        client.SendPayload(Message(1));
        client.SendPayload(Message(2));
        server.PauseInput();
        server.AutoAnswer = false;
        server.Receive(client.TakeOutput());
        Assert.Empty(server.Dispatched);
        server.ResumeInput();
        server.Receive([]);
        Assert.Equal([1, 2], Indexes(server));
    }

    [Fact]
    public void NothingIsSentOnceClosed()
    {
        (TestPeer client, _) = Connected();
        client.Close(new SshDisconnectedException(SshDisconnectReason.ByApplication, "x", byPeer: false), SshDisconnectReason.ByApplication, "x");
        client.TakeOutput();
        client.SendPayload(Message(1));
        Assert.Empty(client.TakeOutput());
    }

    [Fact]
    public void RequestingAKeyExchangeBeforeTheFirstIsDoneThrows()
    {
        TestPeer client = TestPeer.Client();
        client.Start();
        Assert.Throws<InvalidOperationException>(client.Transport.RequestKeyExchange);
        Assert.Throws<InvalidOperationException>(client.Transport.AcceptHostKey);
        Assert.Throws<InvalidOperationException>(() => client.Transport.ProvideSignature([]));
        Assert.Throws<InvalidOperationException>(() => client.Transport.SendPing([]));
    }

    public static TheoryData<string, string?> Protections()
    {
        var data = new TheoryData<string, string?>();
        SshAlgorithmPreferences set = SshAlgorithms.Available(SshAlgorithms.Legacy(SshRole.Client));
        foreach (string cipher in set.Ciphers)
        {
            if (CipherSpec.Find(cipher)!.Value.IsAead)
            {
                data.Add(cipher, null);
                continue;
            }

            foreach (string mac in set.Macs)
            {
                data.Add(cipher, mac);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Protections))]
    public void SealingAndOpeningAllocateNothing(string cipher, string? mac)
    {
        // A CBC transform is the platform's and is not held to this.
        if (cipher.EndsWith("-cbc", StringComparison.Ordinal))
        {
            return;
        }

        CipherSpec spec = CipherSpec.Find(cipher)!.Value;
        MacSpec? macSpec = mac is null ? null : MacSpec.Find(mac);
        byte[] key = RandomNumberGenerator.GetBytes(spec.KeyLength);
        byte[] iv = RandomNumberGenerator.GetBytes(spec.IvLength);
        byte[] macKey = RandomNumberGenerator.GetBytes(macSpec?.KeyLength ?? 0);
        using PacketProtector send = PacketProtectors.Create(spec, macSpec, key, iv, macKey, sending: true);
        using PacketProtector receive = PacketProtectors.Create(spec, macSpec, key, iv, macKey, sending: false);
        int length = send.LengthIsSeparate ? 1024 : 1020;
        byte[] packet = new byte[4 + length + send.TagLength];

        void Once(uint sequence)
        {
            BinaryPrimitives.WriteInt32BigEndian(packet, length);
            send.Seal(sequence, packet);
            if (receive.OpenLength(sequence, packet.AsSpan(0, receive.LengthPrefixSize)) != length || !receive.Open(sequence, packet))
            {
                Assert.Fail("The packet did not open.");
            }
        }

        for (uint i = 0; i < 100; i++)
        {
            Once(i);
        }

        // The best of several rounds: something other than the packets now and then allocates a little on this thread. An allocation
        // per packet would show in every round.
        long least = long.MaxValue;
        uint next = 100;
        for (int round = 0; round < 5 && least > 0; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 1000; i++)
            {
                Once(next++);
            }

            least = Math.Min(least, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        Assert.Equal(0, least);
    }
}
