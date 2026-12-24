using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Transport;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>Limits set as high as their types go must not wrap the arithmetic that uses them.</summary>
public class LargeLimitTests
{
    [Fact]
    public void QueuedBytesAreCountedWithoutWrapping()
    {
        SshLimits limits = SshLimits.Default with { MaxBufferedBytes = int.MaxValue };
        using TestPeer client = TestPeer.Client();
        using TestPeer server = TestPeer.Server(o => o with { Limits = limits });
        Wire.Connect(client, server);
        server.Authenticate();
        server.Transport.RequestKeyExchange();
        server.Transport.SendPayload([94, 0]);

        // As after many millions of small messages, without the memory they would take.
        HeldPackets(server.Transport) = 30_000_000;

        Assert.Equal(int.MaxValue, server.PendingOutputBytes);
        server.Transport.SendPayload([94, 0]);
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void APacketLimitAtTheTopOfAnIntStillRefusesAPacketOverIt()
    {
        using TestPeer server = TestPeer.Server(o => o with { Limits = SshLimits.Default with { MaxPacketLength = int.MaxValue } });
        server.Start();
        server.Receive(Wire.Line("SSH-2.0-script"));
        server.Receive([0x7F, 0xFF, 0xFF, 0xFC, 4, 20, 0, 0]);
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void ABufferGrowsNoFurtherThanAnArrayCan()
    {
        Assert.Equal(Array.MaxLength, ByteQueue.Grow(1 << 30, (1L << 30) + 10));
        Assert.Equal(8192, ByteQueue.Grow(4096, 4097));
        Assert.Throws<SshProtocolException>(() => ByteQueue.Grow(8192, Array.MaxLength + 1L));
    }

    [Theory]
    [InlineData("authentication")]
    [InlineData("key exchange")]
    [InlineData("rekey")]
    [InlineData("keepalive")]
    [InlineData("channel")]
    public void ATimeLimitAsLongAsATimeSpanCanBeNeverComesDue(string which)
    {
        SshLimits limits = which switch
        {
            "authentication" => SshLimits.Default with { AuthenticationTimeout = TimeSpan.MaxValue },
            "key exchange" => SshLimits.Default with { KeyExchangeTimeout = TimeSpan.MaxValue },
            "rekey" => SshLimits.Default with { RekeyInterval = TimeSpan.MaxValue },
            "keepalive" => SshLimits.Default with { KeepAliveInterval = TimeSpan.MaxValue },
            _ => SshLimits.Default,
        };
        TestHostKey host = TestHostKey.Ed25519Key();
        using var client = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = "test",
            Algorithms = SshAlgorithms.Default(SshRole.Client),
            Credentials = [SshCredential.Password("test password")],
            Limits = limits,
            ChannelTimeouts = which == "channel"
                ? [new SshChannelTimeout("session", TimeSpan.MaxValue), new SshChannelTimeout("global", TimeSpan.MaxValue)]
                : [],
        });
        using var server = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [host.Public],
            AuthenticationMethods = ["password"],
            Algorithms = SshAlgorithms.Default(SshRole.Server),
            Limits = limits,
        });
        TimeSpan now = TimeSpan.FromSeconds(1);
        client.Start(now);
        server.Start(now);

        void Answer(SshEngine engine)
        {
            while (engine.TryReadEvent(out SshEvent? sshEvent))
            {
                switch (sshEvent)
                {
                    case HostKeyVerificationRequired:
                        engine.AcceptHostKey();
                        break;
                    case SignatureRequired sign:
                        engine.ProvideSignature(host.Sign(sign.Data.Span, sign.Algorithm));
                        break;
                    case PasswordRequired:
                        engine.ProvidePassword("test password"u8);
                        break;
                    case AuthenticationRequested { Attempt: SshPasswordAttempt }:
                        engine.AcceptAuthentication(new SshSessionPolicy { AllowExec = true });
                        break;
                    case AuthenticationRequested:
                        engine.RejectAuthentication();
                        break;
                    case ChannelOpenRequested open:
                        engine.AcceptChannel(open.Channel);
                        break;
                }

                engine.Receive([], now);
                _ = engine.NextDeadline;
            }
        }

        void Pump()
        {
            for (int i = 0; i < 100; i++)
            {
                byte[] up = client.Output.ToArray();
                client.ConsumeOutput(up.Length);
                byte[] down = server.Output.ToArray();
                server.ConsumeOutput(down.Length);
                server.Receive(up, now);
                client.Receive(down, now);
                Answer(client);
                Answer(server);
                _ = client.NextDeadline;
                _ = server.NextDeadline;
            }
        }

        Pump();
        client.OpenChannel(new SessionOpenData());
        Pump();
        client.RequestKeyExchange();
        now += TimeSpan.FromSeconds(2);
        client.Advance(now);
        server.Advance(now);
        Pump();

        Assert.Equal(SshEnginePhase.Connection, client.Phase);
        Assert.Equal(SshEnginePhase.Connection, server.Phase);
    }

    // The server's own timers, which take less than the engine's deadlines, over a real connection.
    [Fact]
    public async Task AServerWithTheLongestGraceTimeServes()
    {
        using var deadline = new CancellationTokenSource(Server.Servers.Patience);
        using ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        using var passwords = new SshPasswordList(new() { MemoryKiB = 64, Passes = 1, Parallelism = 1 }).Add("alice", "correct horse");
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = passwords,
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = (_, _) => Task.FromResult(7),
            Limits = SshLimits.Default with { AuthenticationTimeout = TimeSpan.MaxValue },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, deadline.Token);
        await using SshConnection connection = await SshConnection.ConnectAsync(
            new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = listener.LocalEndPoint.Port,
                UserName = "alice",
                Credentials = [SshCredential.Password("correct horse")],
                HostKeyVerifier = SshHostKeyVerifiers.PublicKey(settings.HostKeys[0].PublicKey),
            },
            deadline.Token);
        Assert.Equal(7, (await connection.RunAsync("x", deadline.Token)).ExitStatus);
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_heldPackets")]
    private static extern ref int HeldPackets(TransportLayer transport);
}
