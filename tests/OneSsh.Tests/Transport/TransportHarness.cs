using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Transport;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>A host key with its private half, for answering <see cref="SignatureRequired"/>.</summary>
internal sealed class TestHostKey
{
    private readonly Func<byte[], string, byte[]> _sign;

    private TestHostKey(SshPublicKey publicKey, Func<byte[], string, byte[]> sign, SshCertificate? certificate = null)
    {
        PublicKey = publicKey;
        _sign = sign;
        Certificate = certificate;
    }

    public SshPublicKey PublicKey { get; }

    public SshCertificate? Certificate { get; }

    /// <summary>The authority that signed <see cref="Certificate"/>.</summary>
    public SshPublicKey? Authority { get; private init; }

    public SshHostPublicKey Public => new(PublicKey, Certificate);

    public byte[] Sign(ReadOnlySpan<byte> data, string algorithm)
    {
        using var writer = new SshWriter();
        writer.WriteString(algorithm);
        writer.WriteString(_sign(data.ToArray(), algorithm));
        return writer.ToArray();
    }

    public static TestHostKey Ed25519Key()
    {
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        byte[] publicKey = new byte[32];
        Ed25519.DerivePublicKey(seed, publicKey);
        using var writer = new SshWriter();
        writer.WriteString("ssh-ed25519");
        writer.WriteString(publicKey);
        return new TestHostKey(SshPublicKey.Parse(writer.Written), (data, _) =>
        {
            byte[] signature = new byte[64];
            Assert.True(Ed25519.TrySign(seed, data, signature, out int _));
            return signature;
        });
    }

    public static TestHostKey Ecdsa(int bits)
    {
        (ECCurve curve, HashAlgorithmName hash) = bits switch
        {
            256 => (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256),
            384 => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
            _ => (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512),
        };
        var ecdsa = ECDsa.Create(curve);
        ECParameters parameters = ecdsa.ExportParameters(false);
        using var writer = new SshWriter();
        writer.WriteString("ecdsa-sha2-nistp" + bits);
        writer.WriteString("nistp" + bits);
        writer.WriteString((byte[])[4, .. parameters.Q.X!, .. parameters.Q.Y!]);
        return new TestHostKey(SshPublicKey.Parse(writer.Written), (data, _) =>
        {
            byte[] joined = ecdsa.SignData(data, hash);
            using var signature = new SshWriter();
            signature.WriteMpint(joined.AsSpan(0, joined.Length / 2));
            signature.WriteMpint(joined.AsSpan(joined.Length / 2));
            return signature.ToArray();
        });
    }

    public static TestHostKey Rsa()
    {
        var rsa = RSA.Create(2048);
        RSAParameters parameters = rsa.ExportParameters(false);
        using var writer = new SshWriter();
        writer.WriteString("ssh-rsa");
        writer.WriteMpint(parameters.Exponent!);
        writer.WriteMpint(parameters.Modulus!);
        return new TestHostKey(SshPublicKey.Parse(writer.Written), (data, algorithm) => rsa.SignData(data,
            algorithm == "rsa-sha2-256" ? HashAlgorithmName.SHA256 : algorithm == "ssh-rsa" ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA512,
            RSASignaturePadding.Pkcs1));
    }

    /// <summary>An Ed25519 host certificate signed by a throwaway authority.</summary>
    public static TestHostKey Ed25519Certificate()
    {
        TestHostKey host = Ed25519Key();
        TestHostKey authority = Ed25519Key();
        using var writer = new SshWriter();
        writer.WriteString("ssh-ed25519-cert-v01@openssh.com");
        writer.WriteString(RandomNumberGenerator.GetBytes(32));
        writer.WriteString(host.PublicKey.Ed25519Key.Span);
        writer.WriteUInt64(1);
        writer.WriteUInt32(2);
        writer.WriteString("test host");
        using var principals = new SshWriter();
        principals.WriteString("127.0.0.1");
        writer.WriteString(principals.Written);
        writer.WriteUInt64(0);
        writer.WriteUInt64(ulong.MaxValue);
        writer.WriteString(ReadOnlySpan<byte>.Empty);
        writer.WriteString(ReadOnlySpan<byte>.Empty);
        writer.WriteString(ReadOnlySpan<byte>.Empty);
        writer.WriteString(authority.PublicKey.Blob.Span);
        byte[] signature = authority.Sign(writer.Written, "ssh-ed25519");
        writer.WriteString(signature);
        return new TestHostKey(host.PublicKey, host._sign, SshCertificate.Parse(writer.Written)) { Authority = authority.PublicKey };
    }
}

/// <summary>One transport layer over a fake engine, with a clock the test moves.</summary>
internal sealed class TestPeer : ITransportHost, IDisposable
{
    private readonly TestHostKey? _hostKey;

    public TestPeer(SshRole role, SshEngineOptions options, TestHostKey? hostKey = null)
    {
        Role = role;
        Limits = options.Limits;
        _hostKey = hostKey;
        Transport = new TransportLayer(this, options);
    }

    public static SshAlgorithmPreferences Algorithms(SshRole role) => SshAlgorithms.Default(role);

    public static TestPeer Client(Func<SshClientEngineOptions, SshClientEngineOptions>? configure = null)
    {
        var options = new SshClientEngineOptions { UserName = "test", Algorithms = Algorithms(SshRole.Client) };
        return new TestPeer(SshRole.Client, configure?.Invoke(options) ?? options);
    }

    public static TestPeer Server(Func<SshServerEngineOptions, SshServerEngineOptions>? configure = null, TestHostKey? hostKey = null)
    {
        hostKey ??= TestHostKey.Ed25519Key();
        var options = new SshServerEngineOptions
        {
            HostKeys = [hostKey.Public],
            AuthenticationMethods = ["none"],
            Algorithms = Algorithms(SshRole.Server),
        };
        return new TestPeer(SshRole.Server, configure?.Invoke(options) ?? options, hostKey);
    }

    public TransportLayer Transport { get; }

    public List<SshEvent> Events { get; } = [];

    public List<byte[]> Dispatched { get; } = [];

    public SshException? Error { get; private set; }

    public bool AutoAnswer { get; set; } = true;

    public bool AuthenticationStarted { get; private set; }

    public int KeepAlives { get; private set; }

    public SshRole Role { get; }

    public SshLimits Limits { get; }

    public TimeSpan Now { get; set; }

    public bool IsClosed { get; private set; }

    public bool IsInputPaused { get; private set; }

    public bool IsEventQueueFull => false;

    public void Processed(int payloadLength)
    {
    }

    public ReadOnlyMemory<byte> SessionId => Transport.SessionId;

    public ReadOnlyMemory<byte> ServerHostKey => Transport.ServerHostKey;

    public string PeerIdentification => Transport.PeerIdentification;

    public IReadOnlyList<string> ServerSignatureAlgorithms => Transport.ServerSignatureAlgorithms;

    public bool ServerSupportsHostBoundAuthentication => Transport.ServerSupportsHostBoundAuthentication;

    public int PendingOutputBytes => Transport.PendingOutputBytes;

    public int Exchanges => Events.OfType<KeyExchangeCompleted>().Count();

    public void Start() => Transport.Start();

    public void Receive(ReadOnlySpan<byte> data)
    {
        if (!IsClosed)
        {
            Transport.ReceiveBytes(data);
            Answer();
        }
    }

    public byte[] TakeOutput()
    {
        byte[] output = Transport.Output.ToArray();
        Transport.ConsumeOutput(output.Length);
        return output;
    }

    public void Advance(TimeSpan now)
    {
        Now = now;
        Transport.Advance();
        Answer();
    }

    public void Authenticate()
    {
        Transport.Authenticated();
    }

    private void Answer()
    {
        while (AutoAnswer && IsInputPaused && !IsClosed)
        {
            SshEvent pending = Events.Last(e => e is SignatureRequired or HostKeyVerificationRequired);
            if (pending is SignatureRequired sign)
            {
                Transport.ProvideSignature(_hostKey!.Sign(sign.Data.Span, sign.Algorithm));
            }
            else
            {
                Transport.AcceptHostKey();
            }

            if (!IsClosed)
            {
                Transport.ReceiveBytes([]);
            }
        }
    }

    public void Send(ISshMessage message) => Transport.SendPayload(message.ToPayload());

    public void SendPayload(ReadOnlySpan<byte> payload) => Transport.SendPayload(payload);

    public void Raise(SshEvent sshEvent) => Events.Add(sshEvent);

    public void PauseInput() => IsInputPaused = true;

    public void ResumeInput() => IsInputPaused = false;

    public void Close(SshException error, SshDisconnectReason reason, string description)
    {
        if (!IsClosed)
        {
            Transport.SendDisconnect(reason, description);
            IsClosed = true;
            Error = error;
            Transport.Wipe();
        }
    }

    public void PeerClosed(SshException error)
    {
        if (!IsClosed)
        {
            IsClosed = true;
            Error = error;
            Transport.Wipe();
        }
    }

    public void CompleteAuthentication(string userName, SshSessionPolicy? policy) => Transport.Authenticated();

    public void BeginKeyExchange()
    {
    }

    public void BeginAuthentication() => AuthenticationStarted = true;

    public bool Dispatch(ReadOnlySpan<byte> payload)
    {
        // As the engine: nothing from the layers above before the service was granted.
        if (!AuthenticationStarted)
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "too early");
        }

        if (payload[0] >= 101)
        {
            return false;
        }

        Dispatched.Add(payload.ToArray());
        return true;
    }

    // As the connection layer: a request the peer has to answer.
    public void SendKeepAlive()
    {
        KeepAlives++;
        SendPayload([80, 0, 0, 0, 1, (byte)'k', 1]);
    }

    public void Dispose() => Transport.Dispose();
}

/// <summary>Moves bytes between two peers until neither has anything to say.</summary>
internal static class Wire
{
    public static void Connect(TestPeer client, TestPeer server)
    {
        client.Start();
        server.Start();
        Pump(client, server);
    }

    public static void Pump(TestPeer client, TestPeer server)
    {
        for (int rounds = 0; rounds < 10_000; rounds++)
        {
            byte[] up = client.TakeOutput();
            byte[] down = server.TakeOutput();
            if (up.Length == 0 && down.Length == 0)
            {
                return;
            }

            server.Receive(up);
            client.Receive(down);
        }

        Assert.Fail("The peers never stopped talking.");
    }

    /// <summary>A packet as it looks before the first NEWKEYS.</summary>
    public static byte[] Plain(ReadOnlySpan<byte> payload)
    {
        int padding = 8 - ((5 + payload.Length) % 8);
        padding += padding < 4 ? 8 : 0;
        byte[] packet = new byte[5 + payload.Length + padding];
        BinaryPrimitives.WriteInt32BigEndian(packet, packet.Length - 4);
        packet[4] = (byte)padding;
        payload.CopyTo(packet.AsSpan(5));
        return packet;
    }

    public static byte[] Plain(ISshMessage message) => Plain(message.ToPayload());

    public static byte[] Line(string text) => Encoding.ASCII.GetBytes(text + "\r\n");

    public static KexInitMessage KexInit(string[] kex, bool follows = false, string cipher = "aes128-gcm@openssh.com", string hostKey = "ssh-ed25519") => new()
    {
        Cookie = new byte[16],
        KeyExchangeAlgorithms = kex,
        ServerHostKeyAlgorithms = [hostKey],
        EncryptionClientToServer = [cipher],
        EncryptionServerToClient = [cipher],
        MacClientToServer = ["hmac-sha2-256"],
        MacServerToClient = ["hmac-sha2-256"],
        CompressionClientToServer = ["none"],
        CompressionServerToClient = ["none"],
        FirstKexPacketFollows = follows,
    };
}
