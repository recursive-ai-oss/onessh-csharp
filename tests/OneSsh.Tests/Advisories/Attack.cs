using System.Buffers.Binary;
using OneSsh.Tests;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests.Advisories;

/// <summary>A whole engine under attack. The attacker is a real transport layer with nothing above it, so it holds correct keys
/// and sends whatever a test says, in any order. No sockets and no clock but the one the test moves.</summary>
internal sealed class Attack : IDisposable
{
    private readonly bool _acceptHostKey;

    private Attack(SshRole role, SshServerEngineOptions? server, SshClientEngineOptions? client, bool acceptHostKey)
    {
        _acceptHostKey = acceptHostKey;
        var key = TestHostKey.Ed25519Key();
        HostKey = key;
        if (role == SshRole.Server)
        {
            server ??= new SshServerEngineOptions
            {
                HostKeys = [],
                AuthenticationMethods = ["publickey", "password", "keyboard-interactive"],
                Algorithms = TestPeer.Algorithms(SshRole.Server),
            };
            Engine = SshEngine.CreateServer(server with { HostKeys = [key.Public] });
            Attacker = TestPeer.Client();
        }
        else
        {
            Engine = SshEngine.CreateClient(client ?? new SshClientEngineOptions
            {
                UserName = "victim",
                Credentials = [SshCredential.Password("secret")],
                Algorithms = TestPeer.Algorithms(SshRole.Client),
            });
            Attacker = TestPeer.Server(hostKey: key);
        }
    }

    public TestHostKey HostKey { get; }

    public SshEngine Engine { get; }

    public TestPeer Attacker { get; }

    /// <summary>Everything the engine raised.</summary>
    public List<SshEvent> Events { get; } = [];

    public TimeSpan Now { get; set; }

    public SshException? Error => Events.OfType<ConnectionClosed>().SingleOrDefault()?.Error;

    public bool Closed => Engine.Phase == SshEnginePhase.Closed;

    /// <summary>A server engine whose attacker has finished the key exchange, and asked for nothing yet.</summary>
    public static Attack OnServer(SshServerEngineOptions? options = null)
    {
        var attack = new Attack(SshRole.Server, options, null, true);
        attack.Start();
        attack.Pump();
        Assert.Equal(SshEnginePhase.Authentication, attack.Engine.Phase);
        return attack;
    }

    /// <summary>A client engine whose attacker has finished the key exchange.</summary>
    public static Attack OnClient(SshClientEngineOptions? options = null)
    {
        var attack = new Attack(SshRole.Client, null, options, true);
        attack.Start();
        attack.Pump();
        Assert.Equal(SshEnginePhase.Authentication, attack.Engine.Phase);
        return attack;
    }

    /// <summary>Engines before anything has been exchanged, for attacks on the handshake.</summary>
    public static Attack Unstarted(SshRole role, bool acceptHostKey = true)
    {
        var attack = new Attack(role, null, null, acceptHostKey);
        attack.Start();
        return attack;
    }

    /// <summary>A server engine after a password login granted <paramref name="policy"/>.</summary>
    public static Attack Authenticated(SshSessionPolicy policy)
    {
        Attack attack = OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));
        attack.Login("alice");
        attack.Engine.AcceptAuthentication(policy);
        attack.Resume();
        Assert.Equal(SshEnginePhase.Connection, attack.Engine.Phase);
        return attack;
    }

    public void Login(string user) =>
        Send(new UserAuthRequestMessage(user, "ssh-connection", new PasswordAuthMethod("secret"u8.ToArray())));

    public void Send(ISshMessage message) => SendPayload(message.ToPayload());

    public void SendPayload(byte[] payload)
    {
        Attacker.SendPayload(payload);
        Pump();
    }

    /// <summary>After an answer to a question of the engine's.</summary>
    public void Resume()
    {
        Engine.Receive([], Now);
        Pump();
    }

    public void Receive(ReadOnlySpan<byte> bytes)
    {
        Engine.Receive(bytes, Now);
        Collect();
    }

    public void Pump()
    {
        for (int round = 0; round < 1000; round++)
        {
            Collect();
            byte[] down = Engine.Output.ToArray();
            Engine.ConsumeOutput(down.Length);
            if (down.Length > 0)
            {
                Attacker.Receive(down);
            }

            byte[] up = Attacker.TakeOutput();
            if (up.Length > 0)
            {
                Engine.Receive(up, Now);
                Collect();
            }

            if (down.Length == 0 && up.Length == 0)
            {
                return;
            }
        }

        Assert.Fail("the two ends never stopped answering each other");
    }

    /// <summary>The messages of the authentication and connection protocols the engine sent.</summary>
    public IEnumerable<byte> Answers => Attacker.Dispatched.Select(payload => payload[0]);

    /// <summary>A packet as it looks before the first keys, as someone on the path could write it.</summary>
    public static byte[] ClearPacket(ReadOnlySpan<byte> payload)
    {
        int padding = 8 - ((5 + payload.Length) % 8);
        padding += padding < 4 ? 8 : 0;
        byte[] packet = new byte[5 + payload.Length + padding];
        BinaryPrimitives.WriteInt32BigEndian(packet, packet.Length - 4);
        packet[4] = (byte)padding;
        payload.CopyTo(packet.AsSpan(5));
        return packet;
    }

    public static byte[] Payload(Action<SshWriter> write)
    {
        using var writer = new SshWriter();
        write(writer);
        return writer.ToArray();
    }

    public void AssertProtocolError()
    {
        Assert.True(Closed);
        Assert.IsType<SshProtocolException>(Error);
    }

    public void Dispose()
    {
        Engine.Dispose();
        Attacker.Dispose();
    }

    private void Start()
    {
        Engine.Start(Now);
        Attacker.Start();
    }

    // Answers what an honest end would, and lets the engine go on with what it had held back meanwhile.
    private void Collect()
    {
        while (Engine.TryReadEvent(out SshEvent? sshEvent))
        {
            bool paused = Engine.IsInputPaused;
            Events.Add(sshEvent);
            if (sshEvent is SignatureRequired signature)
            {
                Engine.ProvideSignature(HostKey.Sign(signature.Data.Span, signature.Algorithm));
            }
            else if (sshEvent is HostKeyVerificationRequired && _acceptHostKey)
            {
                Engine.AcceptHostKey();
            }
            else if (sshEvent is PasswordRequired)
            {
                Engine.ProvidePassword("secret"u8);
            }

            if (paused && !Engine.IsInputPaused)
            {
                Engine.Receive([], Now);
            }
        }
    }
}
