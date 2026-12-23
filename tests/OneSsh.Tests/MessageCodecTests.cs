using System.Buffers.Binary;
using System.Text;
using OneSsh.Fuzz;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

public class MessageCodecTests
{
    private static readonly byte[] Blob = [1, 2, 3, 4];

    private static KexInitMessage KexInit => new()
    {
        Cookie = new byte[16],
        KeyExchangeAlgorithms = ["curve25519-sha256", "ext-info-c", "kex-strict-c-v00@openssh.com"],
        ServerHostKeyAlgorithms = ["ssh-ed25519"],
        EncryptionClientToServer = ["aes128-gcm@openssh.com"],
        EncryptionServerToClient = ["aes128-gcm@openssh.com"],
        MacClientToServer = ["hmac-sha2-256"],
        MacServerToClient = ["hmac-sha2-256"],
        CompressionClientToServer = ["none"],
        CompressionServerToClient = ["none"],
    };

    // Each sample is picked up by the decoder of its number whose result has the same type.
    private static readonly ISshMessage[] Samples =
    [
        new DisconnectMessage(SshDisconnectReason.ByApplication, "bye", "en"),
        new IgnoreMessage(Blob),
        new UnimplementedMessage(7),
        new DebugMessage(true, "hello"),
        new ServiceRequestMessage("ssh-userauth"),
        new ServiceAcceptMessage("ssh-userauth"),
        new ExtInfoMessage([new SshExtension("server-sig-algs", Encoding.ASCII.GetBytes("ssh-ed25519"))]),
        new NewCompressMessage(),
        new PingMessage(Blob),
        new PongMessage(Blob),
        KexInit,
        new NewKeysMessage(),
        new KexEcdhInitMessage(Blob),
        new KexEcdhReplyMessage(Blob, Blob, Blob),
        new KexDhInitMessage(new byte[] { 0x80, 1 }),
        new KexDhReplyMessage(Blob, Blob, Blob),
        new KexDhGexRequestMessage(2048, 3072, 8192),
        new KexDhGexRequestOldMessage(2048),
        new KexDhGexGroupMessage(new byte[] { 0xFF, 1 }, new byte[] { 2 }),
        new KexDhGexInitMessage(Blob),
        new KexDhGexReplyMessage(Blob, Blob, Blob),
        Auth(new NoneAuthMethod()),
        Auth(new PasswordAuthMethod([1, 2])),
        Auth(new PasswordAuthMethod([1, 2], [3])),
        Auth(new PublicKeyAuthMethod("ssh-ed25519", Blob)),
        Auth(new PublicKeyAuthMethod("ssh-ed25519", Blob, Blob)),
        Auth(new PublicKeyAuthMethod("ssh-ed25519", Blob, Blob, Blob)),
        Auth(new KeyboardInteractiveAuthMethod()),
        Auth(new HostBasedAuthMethod("ssh-ed25519", Blob, "host.example.", "user", Blob)),
        Auth(new GssapiWithMicAuthMethod([Blob])),
        Auth(new UnknownAuthMethod("new-method", Blob)),
        new UserAuthFailureMessage(["publickey", "password"], true),
        new UserAuthSuccessMessage(),
        new UserAuthBannerMessage("welcome"),
        new UserAuthPkOkMessage("ssh-ed25519", Blob),
        new UserAuthPasswdChangeReqMessage("expired"),
        new UserAuthInfoRequestMessage("n", "i", "", [new SshPrompt("Password: ", false)]),
        new UserAuthInfoResponseMessage([Blob, []]),
        new UserAuthGssapiResponseMessage(Blob),
        new UserAuthGssapiTokenMessage(Blob),
        new UserAuthGssapiExchangeCompleteMessage(),
        new UserAuthGssapiErrorMessage(1, 2, "m", ""),
        new UserAuthGssapiErrorTokenMessage(Blob),
        new UserAuthGssapiMicMessage(Blob),
        new GlobalRequestMessage(true, new TcpipForwardRequest("localhost", 0)),
        new GlobalRequestMessage(false, new CancelTcpipForwardRequest("localhost", 8022)),
        new GlobalRequestMessage(true, new StreamLocalForwardRequest("/run/a.sock")),
        new GlobalRequestMessage(false, new CancelStreamLocalForwardRequest("/run/a.sock")),
        new GlobalRequestMessage(false, new NoMoreSessionsRequest()),
        new GlobalRequestMessage(true, new KeepAliveRequest()),
        new GlobalRequestMessage(false, new HostKeysRequest([Blob, Blob])),
        new GlobalRequestMessage(true, new HostKeysProveRequest([Blob])),
        new GlobalRequestMessage(true, new UnknownGlobalRequest("x@example.com", Blob)),
        new RequestSuccessMessage(Blob),
        new RequestFailureMessage(),
        Open(new SessionOpenData()),
        Open(new DirectTcpipOpenData("example.com", 80, "127.0.0.1", 5000)),
        Open(new ForwardedTcpipOpenData("localhost", 80, "127.0.0.1", 5000)),
        Open(new X11OpenData("127.0.0.1", 5000)),
        Open(new AuthAgentOpenData()),
        Open(new DirectStreamLocalOpenData("/run/a.sock", "", 0)),
        Open(new ForwardedStreamLocalOpenData("/run/a.sock", "")),
        Open(new UnknownChannelOpenData("tun@openssh.com", Blob)),
        new ChannelOpenConfirmationMessage(1, 2, 3, 4),
        new ChannelOpenFailureMessage(1, SshChannelOpenFailureReason.ConnectFailed, "no", ""),
        new ChannelWindowAdjustMessage(1, 1024),
        new MessageDecoders.Data(1, null, Blob),
        new MessageDecoders.Data(1, 1, Blob),
        new ChannelEofMessage(1),
        new ChannelCloseMessage(1),
        Request(new PtyRequest("xterm", 80, 24, 0, 0, SshTerminalModes.Encode([new SshTerminalMode(42, 1)]))),
        Request(new X11Request(false, "MIT-MAGIC-COOKIE-1", "00ff", 0)),
        Request(new EnvRequest("LANG", "C.UTF-8")),
        Request(new ShellRequest()),
        Request(new ExecRequest("echo \u00e9")),
        Request(new SubsystemRequest("sftp")),
        Request(new WindowChangeRequest(80, 24, 0, 0)),
        Request(new XonXoffRequest(true)),
        Request(new SignalRequest("TERM")),
        Request(new ExitStatusRequest(3)),
        Request(new ExitSignalRequest("KILL", false, "", "")),
        Request(new BreakRequest(500)),
        Request(new EndOfWriteRequest()),
        Request(new AuthAgentRequest()),
        Request(new UnknownChannelRequest("x@example.com", Blob)),
        new ChannelSuccessMessage(1),
        new ChannelFailureMessage(1),
    ];

    public static TheoryData<int> SampleIndexes => new(Enumerable.Range(0, Samples.Length));

    [Theory]
    [MemberData(nameof(SampleIndexes))]
    public void RoundTrips(int index)
    {
        ISshMessage sample = Samples[index];
        byte[] encoded = MessageDecoders.Encode(sample);
        ISshMessage decoded = DecoderFor(sample)(encoded);
        Assert.Equal(sample.GetType(), decoded.GetType());
        Assert.Equal(encoded, MessageDecoders.Encode(decoded));
    }

    [Theory]
    [MemberData(nameof(SampleIndexes))]
    public void TruncatedOrTrailingInputIsAProtocolError(int index)
    {
        ISshMessage sample = Samples[index];
        byte[] encoded = MessageDecoders.Encode(sample);
        MessageDecoders.Decoder decode = DecoderFor(sample);

        // Messages whose tail is opaque or a list running to the end stay valid when cut or extended inside it.
        bool openTail = sample is RequestSuccessMessage
            or UserAuthRequestMessage { Method: UnknownAuthMethod }
            or GlobalRequestMessage { Request: UnknownGlobalRequest or HostKeysRequest or HostKeysProveRequest }
            or ChannelOpenMessage { Data: UnknownChannelOpenData }
            or ChannelRequestMessage { Request: UnknownChannelRequest };
        for (int length = 0; length < encoded.Length; length++)
        {
            Exception? error = Record.Exception(() => decode(encoded.AsSpan(0, length)));
            Assert.True(error is SshProtocolException || (openTail && error is null), $"prefix of {length}: {error}");
        }

        if (!openTail)
        {
            SshProtocolException ex = Assert.Throws<SshProtocolException>(() => decode([.. encoded, 0]));
            Assert.Equal(SshDisconnectReason.ProtocolError, ex.Reason);
        }
    }

    [Fact]
    public void EveryDecoderHasASample()
    {
        foreach ((SshMessageNumber number, MessageDecoders.Decoder decode) in MessageDecoders.All)
        {
            Assert.Contains(Samples, s => s.Number == number && Record.Exception(() => decode(MessageDecoders.Encode(s))) is null);
        }
    }

    [Fact]
    public void DecodesFields()
    {
        var request = ChannelRequestMessage.Read(MessageDecoders.Encode(new ChannelRequestMessage(5, true, new ExecRequest("ls -l"))));
        Assert.Equal((5u, true, "ls -l"), (request.RecipientChannel, request.WantReply, Encoding.UTF8.GetString(((ExecRequest)request.Request).Command.Span)));
        var kex = KexInitMessage.Read(MessageDecoders.Encode(KexInit));
        Assert.Equal(KexInit.KeyExchangeAlgorithms, kex.KeyExchangeAlgorithms);
        Assert.Equal([new SshTerminalMode(42, 1)], SshTerminalModes.Parse([42, 0, 0, 0, 1, 0]));
    }

    [Fact]
    public void ExecCommandBytesSurviveUnchanged()
    {
        byte[] command = [(byte)'l', (byte)'s', (byte)' ', 0xFF, 0xC0, 0x00, (byte)' '];
        var request = ChannelRequestMessage.Read(MessageDecoders.Encode(new ChannelRequestMessage(0, true, new ExecRequest(command))));
        Assert.Equal(command, ((ExecRequest)request.Request).Command.ToArray());

        var session = new SshSessionContext
        {
            Principal = new SshPrincipal("p"),
            UserName = "u",
            Kind = SshSessionKind.Exec,
            CommandBytes = command,
            StandardInput = Stream.Null,
            StandardOutput = Stream.Null,
            StandardError = Stream.Null,
        };
        Assert.Throws<DecoderFallbackException>(() => session.Command);
    }

    [Fact]
    public void OversizedInputIsAProtocolError()
    {
        // A message over the hard ceiling.
        var huge = new byte[(1024 * 1024) + 1];
        huge[0] = (byte)SshMessageNumber.Ignore;
        BinaryPrimitives.WriteUInt32BigEndian(huge.AsSpan(1), (uint)huge.Length - 5);
        Assert.Throws<SshProtocolException>(() => IgnoreMessage.Read(huge));

        // A string length and list counts far beyond the data: refused before anything is allocated.
        Assert.Throws<SshProtocolException>(() => IgnoreMessage.Read([2, 0xFF, 0xFF, 0xFF, 0xFF]));
        Assert.Throws<SshProtocolException>(() => ExtInfoMessage.Read([7, 0xFF, 0xFF, 0xFF, 0xFF]));
        Assert.Throws<SshProtocolException>(() => UserAuthInfoResponseMessage.Read([61, 0, 0, 0, 65]));
        var keys = new GlobalRequestMessage(false, new HostKeysRequest([.. Enumerable.Repeat((ReadOnlyMemory<byte>)Blob, 65)]));
        Assert.Throws<SshProtocolException>(() => GlobalRequestMessage.Read(MessageDecoders.Encode(keys)));
    }

    [Theory]
    [InlineData("a,,b")]
    [InlineData(",a")]
    [InlineData("a b")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void BadNameListIsAProtocolError(string list)
    {
        using var writer = new SshWriter();
        writer.WriteByte((byte)SshMessageNumber.UserAuthFailure);
        writer.WriteString(list);
        writer.WriteByte(0);
        byte[] payload = writer.ToArray();
        Assert.Throws<SshProtocolException>(() => UserAuthFailureMessage.Read(payload));
    }

    [Fact]
    public void BadValuesAreProtocolErrors()
    {
        // A user name that is not UTF-8, a negative mpint, a port over 65535.
        Assert.Throws<SshProtocolException>(() => UserAuthRequestMessage.Read([50, 0, 0, 0, 1, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]));
        Assert.Throws<SshProtocolException>(() => KexDhInitMessage.Read([30, 0, 0, 0, 1, 0x80]));
        byte[] forward = MessageDecoders.Encode(new GlobalRequestMessage(true, new TcpipForwardRequest("a", 65536)));
        Assert.Throws<SshProtocolException>(() => GlobalRequestMessage.Read(forward));
    }

    private static UserAuthRequestMessage Auth(AuthMethodData method) => new("user", "ssh-connection", method);

    private static ChannelOpenMessage Open(ChannelOpenData data) => new(1, 2, 3, data);

    private static ChannelRequestMessage Request(ChannelRequest request) => new(1, true, request);

    private static MessageDecoders.Decoder DecoderFor(ISshMessage sample) => MessageDecoders.All.First(entry =>
    {
        if (entry.Number != sample.Number)
        {
            return false;
        }

        try
        {
            return entry.Decode(MessageDecoders.Encode(sample)).GetType() == sample.GetType();
        }
        catch (SshProtocolException)
        {
            return false;
        }
    }).Decode;
}
