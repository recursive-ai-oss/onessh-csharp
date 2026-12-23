using RecursiveAI.OneSsh.Cryptography;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace OneSsh.Tests;

/// <summary>Hostile and awkward peers against the transport.</summary>
public sealed class TransportReviewTests
{
    private static SshAlgorithmPreferences Fast(SshRole role) => SshAlgorithms.Default(role) with
    {
        KeyExchange = ["curve25519-sha256"],
        Ciphers = ["aes128-gcm@openssh.com"],
    };

    private static (TestPeer Client, TestPeer Server) Pair(Func<SshRole, SshAlgorithmPreferences>? set = null)
    {
        set ??= Fast;
        TestPeer client = TestPeer.Client(o => o with { Algorithms = set(SshRole.Client) });
        TestPeer server = TestPeer.Server(o => o with { Algorithms = set(SshRole.Server) });
        return (client, server);
    }

    // Every single-byte change in the clear part of the handshake, in either direction: nothing may throw out of the engine,
    // and both sides may only finish when the changed byte was packet padding, which no hash covers.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AChangedByteOfTheClearHandshakeNeverGoesUnnoticed(bool toServer)
    {
        var survivors = new List<string>();
        int tried = 0;
        for (int flight = 0; flight < 3; flight++)
        {
            for (int offset = 0; ; offset++)
            {
                (TestPeer client, TestPeer server) = Pair();
                using (client)
                using (server)
                {
                    client.Start();
                    server.Start();
                    int seen = 0;
                    bool changed = false, padding = false;
                    for (int round = 0; round < 20; round++)
                    {
                        byte[] up = client.TakeOutput();
                        byte[] down = server.TakeOutput();
                        if (up.Length == 0 && down.Length == 0)
                        {
                            break;
                        }

                        byte[] target = toServer ? up : down;
                        bool clear = !(toServer ? client : server).Events.OfType<KeyExchangeCompleted>().Any()
                            && !(toServer ? server : client).Events.OfType<KeyExchangeCompleted>().Any();
                        if (target.Length > 0 && clear && seen++ == flight && offset < ClearLength(target))
                        {
                            padding = IsPadding(target, offset);
                            target[offset] ^= 0x01;
                            changed = true;
                        }

                        server.Receive(up);
                        client.Receive(down);
                    }

                    if (!changed)
                    {
                        break;
                    }

                    tried++;

                    if (client.AuthenticationStarted && server.AuthenticationStarted && !padding)
                    {
                        survivors.Add($"flight {flight} offset {offset}");
                    }
                }
            }
        }

        Assert.Empty(survivors);
        Assert.InRange(tried, 500, int.MaxValue);
    }

    // How much of the buffer is unprotected: everything up to and including NEWKEYS.
    private static int ClearLength(byte[] data) => Packets(data).LastOrDefault().End is var end && end > 0 ? end : data.Length;

    // True when the offset lies in the padding of one of the plaintext packets in the buffer.
    private static bool IsPadding(byte[] data, int offset) => Packets(data).Any(p => offset >= p.PaddingStart && offset < p.End);

    private static IEnumerable<(int PaddingStart, int End)> Packets(byte[] data)
    {
        int at = data.AsSpan().StartsWith("SSH-"u8) ? Array.IndexOf(data, (byte)'\n') + 1 : 0;
        while (at + 6 <= data.Length)
        {
            int length = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(at));
            if (length <= 0 || length > data.Length - at - 4)
            {
                yield break;
            }

            yield return (at + 4 + length - data[at + 4], at + 4 + length);
            if (data[at + 5] == 21)
            {
                yield break; // encrypted from here on
            }

            at += 4 + length;
        }
    }

    public static TheoryData<string, byte[]> Injections() => new()
    {
        { "IGNORE", new IgnoreMessage(ReadOnlyMemory<byte>.Empty).ToPayload() },
        { "DEBUG", new DebugMessage(false, "x", "").ToPayload() },
        { "UNIMPLEMENTED", new UnimplementedMessage(0).ToPayload() },
        { "EXT_INFO", new ExtInfoMessage([]).ToPayload() },
        { "PING", new PingMessage(ReadOnlyMemory<byte>.Empty).ToPayload() },
        { "PONG", new PongMessage(ReadOnlyMemory<byte>.Empty).ToPayload() },
        { "unassigned 8", new byte[] { 8 } },
        { "unassigned 200", new byte[] { 200 } },
    };

    [Theory]
    [MemberData(nameof(Injections))]
    public void StrictKeyExchangeRefusesAnInjectionIntoEitherSide(string what, byte[] payload)
    {
        foreach (bool intoClient in new[] { true, false })
        {
            foreach (bool beforeKexInit in new[] { true, false })
            {
                (TestPeer client, TestPeer server) = Pair();
                client.Start();
                server.Start();
                TestPeer victim = intoClient ? client : server;
                TestPeer other = intoClient ? server : client;
                byte[] identification = other.TakeOutput();
                other.Receive(victim.TakeOutput()); // the other side answers with its KEXINIT
                byte[] kexInit = other.TakeOutput();
                Assert.NotEmpty(kexInit);
                victim.Receive(identification);
                if (beforeKexInit)
                {
                    victim.Receive(Wire.Plain(payload));
                    victim.Receive(kexInit);
                }
                else
                {
                    victim.Receive(kexInit);
                    victim.Receive(Wire.Plain(payload));
                }

                Assert.True(victim.Error is SshProtocolException, $"{what}, client={intoClient}, before={beforeKexInit}: {victim.Error}");
                Assert.False(victim.AuthenticationStarted);
            }
        }
    }

    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(50)]
    [InlineData(52)]
    [InlineData(90)]
    [InlineData(94)]
    public void HigherLayerMessagesAfterAKexInitAreRefusedDuringARekey(int number)
    {
        foreach (bool intoClient in new[] { true, false })
        {
            (TestPeer client, TestPeer server) = Pair();
            Wire.Connect(client, server);
            TestPeer sender = intoClient ? server : client;
            TestPeer victim = intoClient ? client : server;
            sender.Transport.RequestKeyExchange();
            victim.Receive(sender.TakeOutput());

            // The sender holds higher layer messages back, so put one on the wire through its transport's own framing.
            sender.Transport.SendPayload(number is 7 ? new ExtInfoMessage([]).ToPayload() : [(byte)number]);
            byte[] wire = sender.TakeOutput();
            if (number is 7)
            {
                victim.Receive(wire);
                Assert.IsType<SshProtocolException>(victim.Error);
            }
            else
            {
                Assert.Empty(wire); // held, as RFC 4253 section 7.1 requires
            }
        }
    }

    [Theory]
    [InlineData("ecdh-sha2-nistp256", 32)]
    [InlineData("ecdh-sha2-nistp384", 48)]
    [InlineData("ecdh-sha2-nistp521", 66)]
    [InlineData("curve25519-sha256", 0)]
    public void APointOffTheCurveOrOfLowOrderFailsBothSides(string kex, int fieldSize)
    {
        var values = new List<byte[]>();
        if (fieldSize == 0)
        {
            values.Add(new byte[32]);
            values.Add([1, .. new byte[31]]);
        }
        else
        {
            byte[] off = new byte[1 + (2 * fieldSize)];
            off[0] = 4;
            off[fieldSize] = 1;
            off[^1] = 1;
            values.Add(off);
            byte[] zero = new byte[1 + (2 * fieldSize)];
            zero[0] = 4;
            values.Add(zero);
            values.Add([0]);
            values.Add([]);
        }

        foreach (byte[] value in values)
        {
            TestPeer server = TestPeer.Server();
            server.Start();
            server.Receive(Wire.Line("SSH-2.0-script"));
            server.Receive(Wire.Plain(Wire.KexInit([kex])));
            server.Receive(Wire.Plain(new KexEcdhInitMessage(value)));
            Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(server.Error).Reason);

            TestHostKey key = TestHostKey.Ed25519Key();
            TestPeer client = TestPeer.Client(o => o with { Algorithms = Fast(SshRole.Client) with { KeyExchange = [kex] } });
            client.Start();
            client.Receive(Wire.Line("SSH-2.0-script"));
            client.Receive(Wire.Plain(Wire.KexInit([kex])));
            client.Advance(TimeSpan.FromSeconds(3));
            client.Receive(Wire.Plain(new KexEcdhReplyMessage(key.PublicKey.Blob, value, new byte[83])));
            Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(client.Error).Reason);
            Assert.DoesNotContain(client.Events, e => e is HostKeyVerificationRequired);
        }
    }

    // The NIST curve half of a hybrid exchange is checked the same way.
    [Fact]
    public void AHybridExchangeRefusesAPointOffTheCurve()
    {
        Assert.SkipUnless(MLKem.IsSupported, "The platform has no ML-KEM.");
        KeyExchangeMethod method = KeyExchangeMethod.Create("mlkem768nistp256-sha256")!;
        using ClientKeyExchange client = method.CreateClient();
        using ServerKeyExchange server = method.CreateServer();
        using var secret = new SshWriter();
        byte[] offer = client.PublicKey.ToArray();
        Assert.True(server.TryRespond(offer, out byte[] reply, secret));

        offer.AsSpan(offer.Length - 64).Clear();
        reply.AsSpan(reply.Length - 64).Clear();
        using ServerKeyExchange other = method.CreateServer();
        using var unused = new SshWriter();
        Assert.False(other.TryRespond(offer, out _, unused));
        Assert.False(client.TryComplete(reply, unused));
    }

    // A curve the platform does not have is not reported as a bad value from the peer.
    [Fact]
    public void ACurveThePlatformLacksIsAnErrorOfItsOwn()
    {
        Exception error = Assert.ThrowsAny<Exception>(() => new EcdhShare(ECCurve.CreateFromValue("1.2.3.4.5"), 32).Dispose());
        Assert.True(error is PlatformNotSupportedException or CryptographicException, error.ToString());
    }

    [Fact]
    public void AnUnauthenticatedPeerCannotQueueMegabytesOfReplies()
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.Receive(Wire.Plain(Wire.KexInit(["curve25519-sha256"])));
        _ = server.TakeOutput();

        // 4 MiB of unassigned message numbers from a peer that never reads.
        byte[] one = Wire.Plain(new byte[] { 8 });
        byte[] flood = new byte[one.Length * 4096];
        for (int i = 0; i < 4096; i++)
        {
            one.CopyTo(flood, i * one.Length);
        }

        for (int i = 0; i < 64 && server.Error is null; i++)
        {
            server.Receive(flood);
        }

        Assert.InRange(server.Transport.PendingOutputBytes, 0, 300 * 1024);
        Assert.IsType<SshProtocolException>(server.Error);
    }

    private static (TestPeer Client, TestPeer Server) Cbc()
    {
        (TestPeer client, TestPeer server) = Pair(role => SshAlgorithms.Legacy(role) with
        {
            Ciphers = ["aes128-cbc"],
            Macs = ["hmac-sha2-256"],
        });
        Wire.Connect(client, server);
        Assert.True(server.AuthenticationStarted);
        return (client, server);
    }

    // With CBC and a MAC over the plaintext, ending the connection as soon as a decrypted length is out of range tells an
    // attacker something about the block that was decrypted (the 2008 attack on SSH's CBC modes). A length that is in range and
    // one that is not have to end at the same byte with the same error.
    [Fact]
    public void ABadCbcLengthLooksLikeABadMac()
    {
        const int End = 4 + (256 * 1024) + 32;
        (TestPeer client, TestPeer server) = Cbc();
        client.SendPayload(new IgnoreMessage(new byte[100]).ToPayload());
        byte[] badMac = client.TakeOutput();
        badMac[^1] ^= 1;
        Assert.Equal(End, BytesUntilClosed(server, badMac));

        (_, TestPeer other) = Cbc();
        Assert.Equal(End, BytesUntilClosed(other, RandomNumberGenerator.GetBytes(64))); // the length decrypts to noise

        static int BytesUntilClosed(TestPeer victim, byte[] first)
        {
            victim.Receive(first);
            int count = first.Length;
            while (victim.Error is null && count < End + 64)
            {
                victim.Receive([0]);
                count++;
            }

            Assert.Equal(SshDisconnectReason.MacError, Assert.IsType<SshProtocolException>(victim.Error).Reason);
            return count;
        }
    }

    // A client without strict key exchange whose KEXINIT takes longer than the wait: our list still arrives at another cipher.
    [Fact]
    public void ASlowServerWithoutStrictKeyExchangeStillConnects()
    {
        TestPeer client = TestPeer.Client();
        TestPeer server = TestPeer.Server(o => o with { SoftwareVersion = "Old", OfferStrictKeyExchange = false });
        client.Start();
        server.Start();
        client.Receive(Wire.Line("SSH-2.0-Old"));
        client.Advance(TimeSpan.FromSeconds(3));
        byte[] down = server.TakeOutput();
        server.Receive(client.TakeOutput());
        client.Receive(down.AsSpan(Array.IndexOf(down, (byte)'\n') + 1));
        Wire.Pump(client, server);
        Assert.Null(client.Error);
        Assert.Null(server.Error);
        Assert.True(client.AuthenticationStarted);
        Assert.True(server.AuthenticationStarted);
    }

    // The other way round the client's preference decides, so the connection is refused, and the error says why.
    [Fact]
    public void ASlowClientWithoutStrictKeyExchangeThatPrefersChaChaIsRefusedWithTheReason()
    {
        Assert.SkipUnless(SshAlgorithms.IsAvailable("chacha20-poly1305@openssh.com"), "ChaCha20-Poly1305 is not in this build.");
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-Old"));
        server.Advance(TimeSpan.FromSeconds(3));
        server.Receive(Wire.Plain(Wire.KexInit(["curve25519-sha256"], cipher: "chacha20-poly1305@openssh.com")));
        SshNegotiationException error = Assert.IsType<SshNegotiationException>(server.Error);
        Assert.True(error.BlockedByTerrapinProtection);
        Assert.Contains("did not arrive in time", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("zlib")]
    [InlineData("aes128-gcm@openssh.com", true)]
    public void AnAlgorithmNameOfAnotherKindIsRefusedWhenItIsGiven(string name, bool asMac = false)
    {
        SshAlgorithmPreferences set = SshAlgorithms.Default(SshRole.Client);
        Assert.Throws<ArgumentException>(() => asMac ? set with { Macs = [name] } : set with { Ciphers = [name] });
        _ = set with { Ciphers = ["something-unknown"] };
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ClosingZeroesTheKeys(bool byPeer)
    {
        TestHostKey key = TestHostKey.Ed25519Key();
        using var engine = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [key.Public],
            AuthenticationMethods = ["none"],
            Algorithms = Fast(SshRole.Server),
        });
        engine.Start(TimeSpan.Zero);
        engine.Receive(Wire.Line("SSH-2.0-script"), TimeSpan.Zero);
        engine.Receive(Wire.Plain(Wire.KexInit(["curve25519-sha256"])), TimeSpan.Zero);
        byte[] point = new byte[32];
        point[0] = 9;
        engine.Receive(Wire.Plain(new KexEcdhInitMessage(point)), TimeSpan.Zero);
        Assert.True(engine.HoldsKeyMaterial);
        while (engine.TryReadEvent(out SshEvent? sshEvent))
        {
            if (sshEvent is SignatureRequired sign)
            {
                engine.ProvideSignature(key.Sign(sign.Data.Span, sign.Algorithm));
            }
        }

        Assert.True(engine.HoldsKeyMaterial);

        if (byPeer)
        {
            engine.Receive(Wire.Plain(new DisconnectMessage(SshDisconnectReason.ByApplication, "bye")), TimeSpan.Zero);
            engine.ReceiveEndOfStream(TimeSpan.Zero);
        }
        else
        {
            engine.Disconnect();
        }

        Assert.Equal(SshEnginePhase.Closed, engine.Phase);
        Assert.False(engine.HoldsKeyMaterial);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARekeyThePeerNeverFinishesTimesOut(bool byClient)
    {
        (TestPeer client, TestPeer server) = Pair();
        Wire.Connect(client, server);
        TestPeer waiting = byClient ? client : server;

        // Long after the last packet: the time allowed counts from the next call, not from then.
        waiting.Transport.RequestKeyExchange();
        Assert.Equal(TimeSpan.Zero, waiting.Transport.NextDeadline);
        waiting.Advance(TimeSpan.FromMinutes(10));
        Assert.Null(waiting.Error);
        Assert.Equal(TimeSpan.FromMinutes(12), waiting.Transport.NextDeadline);
        waiting.Advance(TimeSpan.FromMinutes(12));
        Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(waiting.Error).Reason);
    }

    [Fact]
    public void AKexInitWithAnEndlessNameListIsRefused()
    {
        TestPeer server = TestPeer.Server();
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.Receive(Wire.Plain(Wire.KexInit([.. Enumerable.Repeat("a", 257)])));
        Assert.Equal(SshDisconnectReason.ProtocolError, Assert.IsType<SshProtocolException>(server.Error).Reason);
    }

    private static SshAlgorithmPreferences Delayed(SshRole role) => Fast(role) with { Compression = ["zlib@openssh.com"] };

    private static void Succeed(TestPeer server)
    {
        server.SendPayload(new UserAuthSuccessMessage().ToPayload());
        server.Authenticate();
    }

    private static void BothWaysWork(TestPeer client, TestPeer server)
    {
        byte[] message = [94, .. new byte[300]];
        for (int i = 0; i < 3; i++)
        {
            client.SendPayload(message);
            server.SendPayload(message);
            Wire.Pump(client, server);
        }

        Assert.Null(client.Error);
        Assert.Null(server.Error);
        Assert.Equal(3, server.Dispatched.Count(p => p.AsSpan().SequenceEqual(message)));
        Assert.Equal(3, client.Dispatched.Count(p => p.AsSpan().SequenceEqual(message)));
    }

    // zlib@openssh.com: what a client sends before SSH_MSG_USERAUTH_SUCCESS reaches it is not compressed, although it arrives
    // after the server sent that message.
    [Theory]
    [InlineData("a message pipelined behind the request")]
    [InlineData("a client rekey pipelined behind the request")]
    [InlineData("success held back by a server rekey")]
    public void DelayedCompressionStartsWhereTheClientStartsIt(string how)
    {
        (TestPeer client, TestPeer server) = Pair(Delayed);
        Wire.Connect(client, server);
        switch (how)
        {
            case "a message pipelined behind the request":
                client.SendPayload([50, 1, 2, 3]);
                byte[] early = client.TakeOutput();
                Succeed(server);
                server.Receive(early);
                break;
            case "a client rekey pipelined behind the request":
                client.Transport.RequestKeyExchange();
                byte[] kexInit = client.TakeOutput();
                Succeed(server);
                server.Receive(kexInit);
                break;
            default:
                server.Transport.RequestKeyExchange();
                Succeed(server);
                break;
        }

        Wire.Pump(client, server);
        BothWaysWork(client, server);
        client.Transport.RequestKeyExchange();
        Wire.Pump(client, server);
        StillWorks(client, server);
    }

    // After a rekey, with what was counted so far set aside.
    private static void StillWorks(TestPeer client, TestPeer server)
    {
        client.Dispatched.Clear();
        server.Dispatched.Clear();
        BothWaysWork(client, server);
    }
}
