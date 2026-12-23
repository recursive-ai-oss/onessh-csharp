using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Text;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>What a peer chooses stays bounded: events waiting to be read, names, terminal sizes and variable names.</summary>
public class PeerDataBoundTests
{
    // A packet as it is before any keys (RFC 4253 §6).
    private static byte[] Plain(ReadOnlySpan<byte> payload)
    {
        int padding = 8 - ((5 + payload.Length) % 8);
        padding += padding < 4 ? 8 : 0;
        var packet = new byte[5 + payload.Length + padding];
        BinaryPrimitives.WriteInt32BigEndian(packet, packet.Length - 4);
        packet[4] = (byte)padding;
        payload.CopyTo(packet.AsSpan(5));
        return packet;
    }

    [Fact]
    public void OneReadTurnsOnlySoMuchIntoEvents()
    {
        const int Messages = 2000;
        TestHostKey host = TestHostKey.Ed25519Key();
        using var server = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [host.Public],
            AuthenticationMethods = ["none"],
            Algorithms = SshAlgorithms.Default(SshRole.Server),
        });
        server.Start(TimeSpan.Zero);
        var debug = new DebugMessage(false, new string('a', 4000));
        using var writer = new RecursiveAI.OneCrypto.Wire.Ssh.SshWriter();
        debug.Write(writer);
        byte[] packet = Plain(writer.ToArray());
        var input = new MemoryStream();
        input.Write("SSH-2.0-test\r\n"u8);
        for (int i = 0; i < Messages; i++)
        {
            input.Write(packet);
        }

        server.Receive(input.ToArray(), TimeSpan.Zero);
        server.ReceiveEndOfStream(TimeSpan.Zero);
        Assert.InRange(server.QueuedEvents, 1, 100);

        // Reading takes up the rest, none is lost, and the end of the stream comes after it.
        int read = 0;
        SshEvent? last = null;
        while (server.TryReadEvent(out SshEvent? sshEvent))
        {
            Assert.InRange(server.QueuedEvents, 0, 100);
            last = sshEvent;
            if (sshEvent is DebugReceived received)
            {
                Assert.Equal(1024, received.Message.Length);
                read++;
            }
        }

        Assert.Equal(Messages, read);
        Assert.IsType<ConnectionClosed>(last);
    }

    [Theory]
    [InlineData("signal")]
    [InlineData("exit-signal")]
    public void ASignalNameIsShort(string type)
    {
        ChannelRequest request = type == "signal"
            ? new SignalRequest(new string('A', 100_000))
            : new ExitSignalRequest(new string('A', 100_000), false, "", "");
        using var writer = new RecursiveAI.OneCrypto.Wire.Ssh.SshWriter();
        new ChannelRequestMessage(0, false, request).Write(writer);
        ChannelRequest read = ChannelRequestMessage.Read(writer.ToArray()).Request;
        Assert.Equal(64, (read is SignalRequest signal ? signal.Signal : ((ExitSignalRequest)read).Signal).Length);
    }

    [Fact]
    public void ATerminalIsNoLargerThanAScreenCouldShow()
    {
        var session = new ServerSession(Settings, new SshSessionPolicy { AllowPty = true });
        session.Handle(new PtyRequest("xterm", uint.MaxValue, 32767, 0, 0, default), null);
        Assert.Equal((2048u, 2048u), (session.Terminal!.Columns, session.Terminal.Rows));
        session.Handle(new WindowChangeRequest(100, uint.MaxValue, 0, 0), null);
        Assert.Equal((100u, 2048u), (session.Terminal.Columns, session.Terminal.Rows));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheServersVariableNamesAreComparedAsTheSystemComparesThem(bool ignoreCase)
    {
        var session = new ServerSession(Settings, new SshSessionPolicy { AcceptEnvironment = ["*"] })
        {
            EnvironmentNames = ignoreCase ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal,
        };
        session.Handle(new EnvRequest("ssh_original_command", "forged"), null);
        session.Handle(new EnvRequest("Ssh_Auth_Sock", "/forged"), null);
        var environment = session.Environment(null);
        Assert.Equal(ignoreCase ? 0 : 2, environment.Count);
    }

    private static SshServerSettings Settings { get; } = new()
    {
        HostKeys = [],
        Authenticator = SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(null)),
    };
}
