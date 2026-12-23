using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Tests;
using RecursiveAI.OneSsh.Tests.Configuration;

namespace OneSsh.Tests;

/// <summary>A client and a server engine joined in memory, on a clock the test moves.</summary>
internal sealed class EngineLink : IDisposable
{
    private readonly TestHostKey _host = TestHostKey.Ed25519Key();

    public EngineLink(TimeSpan? interval = null, SshCredential? credential = null, SshAlgorithmPreferences? server = null,
        System.Collections.Immutable.ImmutableArray<SshChannelTimeout> timeouts = default)
    {
        var options = new SshClientEngineOptions
        {
            UserName = "test",
            Algorithms = SshAlgorithms.Default(SshRole.Client),
            Credentials = [credential ?? SshCredential.Password("test password")],
        };
        if (!timeouts.IsDefault)
        {
            options = options with { ChannelTimeouts = timeouts };
        }

        Client = SshEngine.CreateClient(interval is { } set ? options with { KeystrokeInterval = set } : options);
        Server = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [_host.Public],
            AuthenticationMethods = [credential is null ? "password" : "publickey"],
            Algorithms = server ?? SshAlgorithms.Default(SshRole.Server),
        });
        Client.Start(Now);
        Server.Start(Now);
        Settle();
    }

    public SshEngine Client { get; }

    public SshEngine Server { get; }

    public TimeSpan Now { get; private set; }

    public List<SshEvent> ClientSaw { get; } = [];

    /// <summary>What arrived at the server, in order: data as text, "EOF" and request names.</summary>
    public List<string> Arrived { get; } = [];

    public bool RefusePty { get; set; }

    public uint ServerChannel { get; private set; }

    /// <summary>Moves bytes and answers events until both are quiet. The number of writes the client made.</summary>
    public int Settle()
    {
        int sent = 0;
        for (bool moved = true; moved;)
        {
            moved = false;
            byte[] up = Client.Output.ToArray();
            if (up.Length > 0)
            {
                Client.ConsumeOutput(up.Length);
                Server.Receive(up, Now);
                moved = true;
                sent++;
            }

            Answer(Server);
            byte[] down = Server.Output.ToArray();
            if (down.Length > 0)
            {
                Server.ConsumeOutput(down.Length);
                Client.Receive(down, Now);
                moved = true;
            }

            Answer(Client);
        }

        return sent;
    }

    /// <summary>Lets time pass a millisecond at a time, calling the client when it asks to be. The writes it made.</summary>
    public int Run(int milliseconds)
    {
        int sent = 0;
        for (int i = 0; i < milliseconds; i++)
        {
            Now += TimeSpan.FromMilliseconds(1);
            if (Client.NextDeadline <= Now)
            {
                Client.Advance(Now);
                sent += Settle();
            }
        }

        return sent;
    }

    public uint Shell(bool terminal)
    {
        uint channel = Client.OpenChannel(new SessionOpenData());
        Settle();
        if (terminal)
        {
            Client.SendChannelRequest(channel, new PtyRequest("xterm", 80, 24, 0, 0, SshTerminalModes.Encode([])), wantReply: true);
        }

        Client.SendChannelRequest(channel, new ShellRequest(), wantReply: true);
        Settle();
        return channel;
    }

    public void Type(uint channel, string text) =>
        Assert.Equal(text.Length, Client.SendData(channel, System.Text.Encoding.ASCII.GetBytes(text)));

    public void Dispose()
    {
        Client.Dispose();
        Server.Dispose();
    }

    private void Answer(SshEngine engine)
    {
        while (engine.TryReadEvent(out SshEvent? sshEvent))
        {
            if (engine == Client)
            {
                ClientSaw.Add(sshEvent);
            }

            switch (sshEvent)
            {
                case HostKeyVerificationRequired:
                    engine.AcceptHostKey();
                    break;
                case SignatureRequired sign when sign.Credential is null:
                    engine.ProvideSignature(_host.Sign(sign.Data.Span, sign.Algorithm));
                    break;
                case PasswordRequired:
                    engine.ProvidePassword("test password"u8);
                    break;
                case AuthenticationRequested { Attempt: SshPasswordAttempt }:
                    engine.AcceptAuthentication(new SshSessionPolicy { AllowShell = true, AllowPty = true });
                    break;
                case AuthenticationRequested:
                    engine.RejectAuthentication();
                    break;
                case ChannelOpenRequested open:
                    ServerChannel = open.Channel;
                    engine.AcceptChannel(open.Channel);
                    break;
                case ChannelRequestReceived request:
                    Arrived.Add(request.Request.RequestType);
                    if (request.WantReply)
                    {
                        engine.ReplyToChannelRequest(request.Channel, !(RefusePty && request.Request is PtyRequest));
                    }

                    break;
                case ChannelDataReceived data:
                    Arrived.Add(System.Text.Encoding.ASCII.GetString(data.Data.Span));
                    engine.ConsumeData(data.Channel, data.Data.Length);
                    break;
                case ChannelEofReceived:
                    Arrived.Add("EOF");
                    break;
            }

            engine.Receive([], Now);
        }
    }
}

public class KeystrokeTimingTests
{
    [Fact]
    public void TypingLeavesAtAFixedPaceWithChaffAfterIt()
    {
        using var link = new EngineLink();
        uint channel = link.Shell(terminal: true);
        link.Arrived.Clear();

        // The first key leaves at once and starts the clock.
        link.Type(channel, "a");
        Assert.Equal(1, link.Settle());
        Assert.Equal(["a"], link.Arrived);
        link.Run(5);

        // The next ones wait for the interval, together.
        link.Type(channel, "b");
        link.Type(channel, "c");
        Assert.Equal(0, link.Settle());
        Assert.Equal(1, link.Run(20));
        Assert.Equal(["a", "bc"], link.Arrived);

        // Then one packet an interval, for one to three seconds, that the server hands to nobody.
        Assert.InRange(link.Run(800), 39, 41);
        int rest = link.Run(2400);
        Assert.InRange(rest, 1, 111);
        Assert.Equal(0, link.Run(500));
        Assert.Equal(["a", "bc"], link.Arrived);
        Assert.DoesNotContain(link.ClientSaw, e => e is PongReceived);

        // An application's ping is still answered to it.
        link.Client.SendPing("mine"u8);
        link.Settle();
        Assert.Contains(link.ClientSaw, e => e is PongReceived);
    }

    [Fact]
    public void ALargeWriteGoesAtOnceAfterWhatWaitedAndEndsTheChaff()
    {
        using var link = new EngineLink();
        uint channel = link.Shell(terminal: true);
        link.Arrived.Clear();
        link.Type(channel, "a");
        link.Run(5);
        link.Type(channel, "b");
        string paste = new('x', 221);
        link.Type(channel, paste);
        link.Settle();

        Assert.Equal(["a", "b", paste], link.Arrived);
        Assert.Equal(0, link.Run(200));
    }

    [Fact]
    public void WhatWaitsGoesBeforeAResizeAndTheEndOfInput()
    {
        using var link = new EngineLink();
        uint channel = link.Shell(terminal: true);
        link.Arrived.Clear();
        link.Type(channel, "a");
        link.Run(5);
        link.Type(channel, "b");
        link.Client.SendChannelRequest(channel, new WindowChangeRequest(100, 30, 0, 0), wantReply: false);
        link.Type(channel, "c");
        link.Client.SendEof(channel);
        link.Settle();

        Assert.Equal(["a", "b", "window-change", "c", "EOF"], link.Arrived);
    }

    [Theory]
    // Without a terminal, with one refused, and turned off: everything leaves as it is written.
    [InlineData(false, false, 20)]
    [InlineData(true, true, 20)]
    [InlineData(true, false, 0)]
    public void OnlyATerminalSessionIsPaced(bool terminal, bool refused, int interval)
    {
        using var link = new EngineLink(TimeSpan.FromMilliseconds(interval)) { RefusePty = refused };
        uint channel = link.Shell(terminal);
        link.Arrived.Clear();
        link.Type(channel, "a");
        link.Settle();
        link.Type(channel, "b");
        Assert.Equal(1, link.Settle());
        Assert.Equal(["a", "b"], link.Arrived);
        Assert.Equal(0, link.Run(200));
    }

    [Theory]
    [InlineData("", 20)]
    [InlineData("ObscureKeystrokeTiming yes", 20)]
    [InlineData("ObscureKeystrokeTiming no", 0)]
    [InlineData("ObscureKeystrokeTiming interval:80", 80)]
    public async Task TheConfigurationSetsTheInterval(string line, int milliseconds)
    {
        using var home = new ConfigHome();
        SshHostConfiguration host = await home.ResolveAsync(line);
        Assert.Equal(TimeSpan.FromMilliseconds(milliseconds), ConfigConnection.KeystrokeInterval(host));
    }
}

public class SignatureHintTests
{
    [Fact]
    public void ARefusedRsaKeySaysHowToAllowSha1WhenTheServerKnowsNothingElse()
    {
        using ISigningKey rsa = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        SshAlgorithmPreferences old = SshAlgorithms.Default(SshRole.Server) with { PublicKey = ["ssh-rsa"] };
        using var link = new EngineLink(credential: SshCredential.Key(rsa), server: old);

        SshException error = Assert.Single(link.ClientSaw.OfType<ConnectionClosed>()).Error!;
        Assert.IsType<SshAuthenticationException>(error);
        Assert.Contains("PubkeyAcceptedAlgorithms +ssh-rsa", error.Message, StringComparison.Ordinal);
    }
}

public sealed class HostKeyFileSettingTests : IDisposable
{
    private readonly ConfigHome _home = new();
    private readonly TestHostKey _key = TestHostKey.Ed25519Key();

    public void Dispose() => _home.Dispose();

    [Fact]
    public async Task WithBothKnownHostsSettingsNoneNoFileIsRead()
    {
        SshHostConfiguration host = await _home.ResolveAsync("UserKnownHostsFile none\nGlobalKnownHostsFile none");

        var verifier = ConfigConnection.HostKeys(host);

        Assert.Empty(Assert.IsAssignableFrom<SshHostKeyVerifiers.KnownHostsVerifier>(verifier).Paths);
        Assert.Equal(SshHostKeyStatus.Unknown, (await verifier.VerifyAsync(Context(), default)).Status);
    }

    [Fact]
    public async Task AListedKeyIsRevokedAndNothingElseIsAsked()
    {
        string list = Write($"# old keys\n\n  {Line(TestHostKey.Ed25519Key())}\n{Line(_key)} mine\r\n");
        RevokedHostKeyVerifier verifier = Revoking(list);

        SshHostKeyDecision decision = await verifier.VerifyAsync(Context(), default);

        Assert.Equal((SshHostKeyStatus.Revoked, list + ":4"), (decision.Status, decision.TrustedEntry));
        Assert.Equal(SshHostKeyStatus.Trusted, (await verifier.VerifyAsync(Context(TestHostKey.Ed25519Key()), default)).Status);
    }

    [Theory]
    [InlineData("junk line")]
    [InlineData("ssh-ed25519")]
    [InlineData("ssh-ed25519 !!!!")]
    [InlineData("ssh-rsa AAAAC3NzaC1lZDI1NTE5")]
    [InlineData("ssh-ed25519 /////w==")]
    [InlineData("SSHKRL\n\0\0\0\0\u0001")]
    [InlineData(null)]
    public async Task AListThatCannotBeReadRefusesEveryKey(string? content)
    {
        string list = content is null ? Path.Combine(_home.Root, "missing") : Write(content);

        SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(
            async () => await Revoking(list).VerifyAsync(Context(), default));

        Assert.Equal("revokedhostkeys", error.Keyword);
    }

    private static RevokedHostKeyVerifier Revoking(string list) => new RevokedHostKeyVerifier(SshHostKeyVerifiers.AcceptAnyInsecure(), [list]);

    private static string Line(TestHostKey key) => $"{key.PublicKey.TypeName} {Convert.ToBase64String(key.PublicKey.Blob.Span)}";

    private SshHostKeyContext Context(TestHostKey? key = null) => new("host", 22, (key ?? _key).PublicKey, null);

    private string Write(string content) => _home.Write("revoked", content);
}

public class ServerSideProxyTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Theory]
    [InlineData(5)]
    [InlineData(4)]
    public async Task APortOfTheServerProxiesToWhereItIsPermitted(int version)
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer echo = EchoServer.Tcp();
        await using SshForward forward = await connection.ForwardRemoteDynamicAsync("127.0.0.1", 0, [$"127.0.0.1:{echo.Port}"]);

        using (Socket permitted = await SocksAsync(forward.BoundPort, version, echo.Port))
        {
            await permitted.SendAsync("through"u8.ToArray());
            Assert.Equal("through"u8.ToArray(), await ReadAsync(permitted, 7));
        }

        // Refused by the list: an answer that says so, then the end.
        using var refused = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await refused.ConnectAsync(IPAddress.Loopback, forward.BoundPort).WaitAsync(Patience);
        await refused.SendAsync(Request(version, server.Port));
        byte[] answer = await ReadAsync(refused, version == 5 ? 12 : 8);
        Assert.Equal(version == 5 ? 2 : 91, answer[version == 5 ? 3 : 1]);
        Assert.Equal(0, await refused.ReceiveAsync(new byte[1]).WaitAsync(Patience));
    }

    [Fact]
    public async Task AUnixSocketHereTakesTheMaskAndMayReplaceWhatIsThere()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Modes of sockets are a Unix matter.");
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await SshConnection.ConnectAsync(server.Settings(await server.ReadUserKeyAsync()) with
        {
            StreamLocalBindMask = UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute,
            StreamLocalBindUnlink = true,
        });
        string path = Path.Combine(server.Directory, "forward.sock");
        File.WriteAllText(path, "in the way");

        await using SshForward forward = await connection.ForwardLocalAsync(new UnixDomainSocketEndPoint(path), "127.0.0.1", server.Port);

        Assert.Equal((UnixFileMode)0x1F8, OperatingSystem.IsWindows() ? default : File.GetUnixFileMode(path));
    }

    private static byte[] Request(int version, int port) => version == 5
        ? [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, (byte)(port >> 8), (byte)port]
        : [4, 1, (byte)(port >> 8), (byte)port, 127, 0, 0, 1, 0];

    private static async Task<Socket> SocksAsync(int proxy, int version, int port)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, proxy).WaitAsync(Patience);

        // The greeting and the request in one write, as a proxy must cope with.
        await socket.SendAsync(Request(version, port));
        byte[] answer = await ReadAsync(socket, version == 5 ? 12 : 8);
        Assert.Equal(version == 5 ? 0 : 90, answer[version == 5 ? 3 : 1]);
        return socket;
    }

    private static async Task<byte[]> ReadAsync(Socket socket, int count)
    {
        byte[] buffer = new byte[count];
        for (int read = 0; read < count;)
        {
            int more = await socket.ReceiveAsync(buffer.AsMemory(read)).AsTask().WaitAsync(Patience);
            Assert.NotEqual(0, more);
            read += more;
        }

        return buffer;
    }
}
