using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Connection;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

public sealed class ConnectionPolicyTests
{
    private const string Cookie = "00112233445566778899aabbccddeeff";

    private static readonly X11Request X11 = new(false, "MIT-MAGIC-COOKIE-1", Cookie, 0);

    private static ConnectionTestHost Server(SshSessionPolicy policy) => new(SshRole.Server, policy);

    /// <summary>The reason the open was refused with, or null when it was offered to the application.</summary>
    private static SshChannelOpenFailureReason? Open(ConnectionTestHost host, ChannelOpenData data)
    {
        host.Events.Clear();
        host.TakeSent();
        host.Receive(new ChannelOpenMessage(7, 1000, 1000, data));
        if (host.Events.Any(e => e is ChannelOpenRequested))
        {
            return null;
        }

        return ChannelOpenFailureMessage.Read(Assert.Single(host.TakeSent())).Reason;
    }

    /// <summary>The event the application gets, or null when the engine refused the request itself.</summary>
    private static ChannelRequestReceived? Request(ConnectionTestHost host, uint channel, ChannelRequest request, bool reply = true)
    {
        host.Events.Clear();
        host.TakeSent();
        host.Receive(new ChannelRequestMessage(channel, true, request));
        ChannelRequestReceived? received = host.Events.OfType<ChannelRequestReceived>().SingleOrDefault();
        if (received is null)
        {
            // A refused shell or command also closes a session that runs nothing.
            SshMessageNumber[] sent = host.TakeNumbers();
            Assert.Equal(SshMessageNumber.ChannelFailure, sent[0]);
            Assert.All(sent.Skip(1), n => Assert.Equal(SshMessageNumber.ChannelClose, n));
            Assert.Equal(request.RequestType, Assert.Single(host.Events.OfType<PolicyRefused>()).Request);
        }
        else if (reply)
        {
            host.Layer.ReplyToRequest(channel, true);
        }

        return received;
    }

    private static bool Global(ConnectionTestHost host, GlobalRequest request, uint port = 0)
    {
        host.Events.Clear();
        host.TakeSent();
        host.Receive(new GlobalRequestMessage(true, request));
        if (host.Events.Any(e => e is GlobalRequestReceived))
        {
            byte[] data = request is TcpipForwardRequest { Port: 0 } ? [0, 0, (byte)(port >> 8), (byte)port] : [];
            host.Layer.ReplyToGlobalRequest(true, data);
            Assert.Equal(SshMessageNumber.RequestSuccess, Assert.Single(host.TakeNumbers()));
            return true;
        }

        Assert.Equal(SshMessageNumber.RequestFailure, Assert.Single(host.TakeNumbers()));
        return false;
    }

    [Fact]
    public void AnEmptyPolicyRefusesEverything()
    {
        ConnectionTestHost server = Server(SshSessionPolicy.None);
        ChannelOpenData[] opens =
        [
            new SessionOpenData(),
            new DirectTcpipOpenData("localhost", 80, "127.0.0.1", 1),
            new ForwardedTcpipOpenData("localhost", 80, "127.0.0.1", 1),
            new X11OpenData("127.0.0.1", 1),
            new AuthAgentOpenData(),
            new DirectStreamLocalOpenData("/run/x.sock", "", 0),
            new ForwardedStreamLocalOpenData("/run/x.sock", ""),
        ];
        foreach (ChannelOpenData open in opens)
        {
            Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, Open(server, open));
        }

        Assert.False(Global(server, new TcpipForwardRequest("localhost", 8080)));
        Assert.False(Global(server, new TcpipForwardRequest("localhost", 0)));
        Assert.False(Global(server, new CancelTcpipForwardRequest("localhost", 8080)));
        Assert.False(Global(server, new StreamLocalForwardRequest("/run/x.sock")));
        Assert.False(Global(server, new CancelStreamLocalForwardRequest("/run/x.sock")));
        Assert.False(Global(server, new HostKeysRequest([])));
        Assert.Equal(0, server.Layer.ChannelCount);
    }

    [Theory]
    [InlineData("shell")]
    [InlineData("exec")]
    [InlineData("subsystem")]
    [InlineData("pty")]
    [InlineData("env")]
    [InlineData("x11")]
    [InlineData("agent")]
    public void EachSessionGrantAdmitsExactlyWhatItNames(string grant)
    {
        // A second grant only so that the session itself opens.
        SshSessionPolicy policy = grant switch
        {
            "shell" => new() { AllowShell = true },
            "exec" => new() { AllowExec = true },
            "subsystem" => new() { Subsystems = ["sftp"] },
            "pty" => new() { Subsystems = ["none"], AllowPty = true },
            "env" => new() { Subsystems = ["none"], AcceptEnvironment = ["LC_*"] },
            "x11" => new() { Subsystems = ["none"], AllowX11Forwarding = true },
            _ => new() { Subsystems = ["none"], AllowAgentForwarding = true },
        };
        (string Grant, ChannelRequest Request)[] requests =
        [
            ("env", new EnvRequest("LC_ALL", "C")),
            ("pty", new PtyRequest("xterm", 80, 24, 0, 0, new byte[] { 0 })),
            ("x11", X11),
            ("agent", new AuthAgentRequest()),
            ("shell", new ShellRequest()),
            ("exec", new ExecRequest("id"u8.ToArray())),
            ("subsystem", new SubsystemRequest("sftp")),
        ];
        foreach ((string name, ChannelRequest request) in requests)
        {
            ConnectionTestHost server = Server(policy);
            uint s = server.PeerOpens(new SessionOpenData());
            Assert.Equal(name == grant, Request(server, s, request) is not null);
        }

        ConnectionTestHost other = Server(policy);
        Assert.NotNull(Open(other, new DirectTcpipOpenData("localhost", 80, "127.0.0.1", 1)));
        Assert.False(Global(other, new TcpipForwardRequest("localhost", 8080)));
    }

    [Fact]
    public void StateRulesHoldWhateverThePolicy()
    {
        var policy = new SshSessionPolicy
        {
            AllowShell = true,
            AllowExec = true,
            AllowPty = true,
            Subsystems = ["sftp"],
            AcceptEnvironment = ["*"],
            AllowX11Forwarding = true,
        };
        ConnectionTestHost server = Server(policy);
        uint s = server.PeerOpens(new SessionOpenData());
        Assert.Null(Request(server, s, new WindowChangeRequest(1, 1, 0, 0)));
        Assert.Null(Request(server, s, new SignalRequest("INT")));
        Assert.Null(Request(server, s, new BreakRequest(0)));
        Assert.Null(Request(server, s, new ExitStatusRequest(0)));
        Assert.Null(Request(server, s, new XonXoffRequest(true)));
        Assert.Null(Request(server, s, new EnvRequest("A=B", "c")));
        Assert.Null(Request(server, s, new EnvRequest("A", "c\0d")));
        Assert.Null(Request(server, s, new PtyRequest("x", 1, 1, 0, 0, new byte[] { 1, 0 })));
        Assert.Null(Request(server, s, X11 with { AuthCookie = "00; rm -rf /" }));
        Assert.Null(Request(server, s, X11 with { AuthProtocol = "a b" }));
        Assert.NotNull(Request(server, s, X11));
        Assert.Null(Request(server, s, X11));
        Assert.NotNull(Request(server, s, new PtyRequest("x", 1, 1, 0, 0, default)));
        Assert.Null(Request(server, s, new PtyRequest("x", 1, 1, 0, 0, default)));
        Assert.NotNull(Request(server, s, new ShellRequest()));

        // One program per channel, and nothing that sets one up afterwards.
        Assert.Null(Request(server, s, new ShellRequest()));
        Assert.Null(Request(server, s, new ExecRequest("id"u8.ToArray())));
        Assert.Null(Request(server, s, new SubsystemRequest("sftp")));
        Assert.Null(Request(server, s, new EnvRequest("LANG", "C")));
        Assert.NotNull(Request(server, s, new SignalRequest("INT")));
        Assert.NotNull(Request(server, s, new WindowChangeRequest(1, 1, 0, 0)));
    }

    [Fact]
    public void ASubsystemRefusedByTheApplicationLeavesTheChannelToACommand()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowExec = true, Subsystems = ["sftp"] });
        uint s = server.PeerOpens(new SessionOpenData());
        Assert.NotNull(Request(server, s, new SubsystemRequest("sftp"), reply: false));
        server.Layer.ReplyToRequest(s, false);
        Assert.Equal([SshMessageNumber.ChannelFailure], server.TakeNumbers());
        Assert.NotNull(Request(server, s, new ExecRequest("id"u8.ToArray())));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AProgramRefusedByTheApplicationClosesTheChannelAfterTheReply(bool shell)
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowShell = true, AllowExec = true });
        uint s = server.PeerOpens(new SessionOpenData());
        ChannelRequest program = shell ? new ShellRequest() : new ExecRequest("id"u8.ToArray());
        Assert.NotNull(Request(server, s, program, reply: false));
        server.Layer.ReplyToRequest(s, false);
        Assert.Equal([SshMessageNumber.ChannelFailure, SshMessageNumber.ChannelClose], server.TakeNumbers());

        // Nothing may follow the close, and the peer's own close frees the channel.
        server.Events.Clear();
        server.Receive(new ChannelRequestMessage(s, true, new ExecRequest("id"u8.ToArray())));
        server.Receive(new ChannelCloseMessage(s));
        Assert.Empty(server.TakeSent());
        Assert.IsType<ChannelClosed>(Assert.Single(server.Events));
        Assert.Null(server.Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARefusedCommandThatAsksForNoReplyClosesTheChannel(bool wantReply)
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { Subsystems = ["sftp"] });
        uint s = server.PeerOpens(new SessionOpenData());
        server.Receive(new ChannelRequestMessage(s, wantReply, new ExecRequest("id"u8.ToArray())));
        Assert.Equal(wantReply ? [SshMessageNumber.ChannelFailure, SshMessageNumber.ChannelClose] : [SshMessageNumber.ChannelClose],
            server.TakeNumbers());
    }

    [Fact]
    public void TheCloseForARefusedCommandKeepsItsPlaceBehindEarlierReplies()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { Subsystems = ["sftp"], AllowAgentForwarding = true });
        uint s = server.PeerOpens(new SessionOpenData());
        server.Receive(new ChannelRequestMessage(s, true, new AuthAgentRequest()));
        server.Receive(new ChannelRequestMessage(s, false, new ExecRequest("id"u8.ToArray())));
        server.Events.Clear();

        // Sent before the client could hear of the refusal: it must not start on a channel about to close.
        server.Receive(new ChannelRequestMessage(s, true, new SubsystemRequest("sftp")));
        Assert.Empty(server.Events);
        Assert.Empty(server.TakeSent());

        server.Layer.ReplyToRequest(s, true);
        Assert.Equal([SshMessageNumber.ChannelSuccess, SshMessageNumber.ChannelClose], server.TakeNumbers());
    }

    [Fact]
    public void ASecondCommandRefusedOnARunningSessionLeavesItRunning()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowExec = true, AllowShell = true });
        uint s = server.PeerOpens(new SessionOpenData());
        Assert.NotNull(Request(server, s, new ExecRequest("id"u8.ToArray())));
        server.TakeSent();
        server.Receive(new ChannelRequestMessage(s, true, new ShellRequest()));
        server.Receive(new ChannelRequestMessage(s, false, new ExecRequest("id"u8.ToArray())));
        Assert.Equal([SshMessageNumber.ChannelFailure], server.TakeNumbers());
    }

    [Fact]
    public void EnvironmentIsBounded()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowShell = true, AcceptEnvironment = ["*"] });
        uint s = server.PeerOpens(new SessionOpenData());
        for (int i = 0; i < 128; i++)
        {
            Assert.NotNull(Request(server, s, new EnvRequest("V" + i, "x")));
        }

        Assert.Null(Request(server, s, new EnvRequest("ONE_MORE", "x")));
        uint other = server.PeerOpens(new SessionOpenData());
        Assert.Null(Request(server, other, new EnvRequest("BIG", new string('x', 70000))));
    }

    [Fact]
    public void AForcedCommandReplacesWhatWasAskedAndGrantsNothing()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowShell = true, Subsystems = ["sftp"], ForcedCommand = "backup" });
        foreach (ChannelRequest asked in new ChannelRequest[] { new ShellRequest(), new SubsystemRequest("sftp") })
        {
            uint s = server.PeerOpens(new SessionOpenData());
            ChannelRequestReceived received = Request(server, s, asked)!;
            Assert.Equal("backup"u8.ToArray(), Assert.IsType<ExecRequest>(received.Request).Command.ToArray());
            Assert.Equal(asked, received.Replaced);
        }

        uint refused = server.PeerOpens(new SessionOpenData());
        Assert.Null(Request(server, refused, new SubsystemRequest("other")));
        Assert.Null(Request(server, refused, new ExecRequest("id"u8.ToArray())));
        Assert.NotNull(Open(Server(new SshSessionPolicy { ForcedCommand = "backup" }), new SessionOpenData()));
    }

    [Fact]
    public void RequestsOnForwardingChannelsAreRefused()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowShell = true, LocalForwarding = [new("*", null)] });
        uint channel = server.PeerOpens(new DirectTcpipOpenData("h", 1, "127.0.0.1", 1));
        Assert.Null(Request(server, channel, new ShellRequest()));
    }

    [Theory]
    [InlineData("db.internal", 5432, true)]
    [InlineData("DB.Internal", 5432, true)]
    [InlineData("db.internal", 5433, false)]
    [InlineData("db.internal.example.org", 5432, false)]
    [InlineData("web.corp", 1, true)]
    [InlineData("web.corp\0.evil", 1, false)]
    [InlineData("web .corp", 1, false)]
    [InlineData("10.0.0.7", 22, true)]
    [InlineData("10.0.0.7.evil.example", 22, false)]
    public void LocalForwardingRules(string host, int port, bool allowed)
    {
        ConnectionTestHost server = Server(new SshSessionPolicy
        {
            LocalForwarding = [new("db.internal", 5432), new("*.corp", null), new("10.0.0.*", 22)],
        });
        SshChannelOpenFailureReason? reason = Open(server, new DirectTcpipOpenData(host, (uint)port, "127.0.0.1", 1));
        Assert.Equal(allowed ? null : SshChannelOpenFailureReason.AdministrativelyProhibited, reason);
    }

    [Theory]
    [InlineData("/run/app/a.sock", true)]
    [InlineData("/run/app/a.sock.bak", false)]
    [InlineData("/run/app/sub/a.sock", false)]
    [InlineData("/run/app/../a.sock", false)]
    [InlineData("/run/app/a.sock\0x", false)]
    [InlineData("", false)]
    public void StreamForwardingPaths(string path, bool allowed)
    {
        ConnectionTestHost server = Server(new SshSessionPolicy
        {
            LocalStreamForwarding = ["/run/app/*.sock"],
            RemoteStreamForwarding = ["/run/app/*.sock"],
        });
        Assert.Equal(allowed, Open(server, new DirectStreamLocalOpenData(path, "", 0)) is null);
        Assert.Equal(allowed, Global(server, new StreamLocalForwardRequest(path)));
        Assert.Equal(allowed, Global(server, new CancelStreamLocalForwardRequest(path)));
        Assert.False(Global(server, new CancelStreamLocalForwardRequest(path)));
    }

    [Fact]
    public void RemoteForwardingIsListenedOnAndCancelledOnlyWhereGranted()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { RemoteForwarding = [new("localhost", 8080), new("127.0.0.1", null)] });
        Assert.True(Global(server, new TcpipForwardRequest("localhost", 8080)));
        Assert.False(Global(server, new TcpipForwardRequest("localhost", 8081)));
        Assert.False(Global(server, new TcpipForwardRequest("localhost", 0)));
        Assert.False(Global(server, new TcpipForwardRequest("", 8080)));
        Assert.False(Global(server, new TcpipForwardRequest("0.0.0.0", 8080)));
        Assert.True(Global(server, new TcpipForwardRequest("127.0.0.1", 0), 40000));
        Assert.False(Global(server, new CancelTcpipForwardRequest("127.0.0.1", 40001)));
        Assert.True(Global(server, new CancelTcpipForwardRequest("127.0.0.1", 40000)));
        Assert.False(Global(server, new CancelTcpipForwardRequest("127.0.0.1", 40000)));
        Assert.True(Global(server, new CancelTcpipForwardRequest("localhost", 8080)));
    }

    [Fact]
    public void ForwardsAreBounded()
    {
        var server = new ConnectionTestHost(SshRole.Server, new SshSessionPolicy { RemoteForwarding = [new("*", null)] },
            new SshLimits { MaxChannels = 3 });
        for (uint port = 1; port <= 3; port++)
        {
            Assert.True(Global(server, new TcpipForwardRequest("localhost", port)));
        }

        Assert.False(Global(server, new TcpipForwardRequest("localhost", 4)));
    }

    [Fact]
    public void MaxSessionsAndNoMoreSessionsHold()
    {
        ConnectionTestHost server = Server(new SshSessionPolicy { AllowShell = true, MaxSessions = 2, LocalForwarding = [new("*", null)] });
        server.PeerOpens(new SessionOpenData());
        uint second = server.PeerOpens(new SessionOpenData());
        Assert.Equal(SshChannelOpenFailureReason.ResourceShortage, Open(server, new SessionOpenData()));
        server.Receive(new ChannelCloseMessage(second));
        Assert.Null(Open(server, new SessionOpenData()));

        server.Receive(new GlobalRequestMessage(false, new NoMoreSessionsRequest()));
        Assert.Null(Open(server, new DirectTcpipOpenData("h", 1, "127.0.0.1", 1)));
        Assert.Null(server.Error);
        server.Receive(new ChannelOpenMessage(9, 1000, 1000, new SessionOpenData()));
        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void AClientTakesOnlyWhatItAskedFor()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        var tcp = new ForwardedTcpipOpenData("localhost", 8080, "127.0.0.1", 1);
        var chosen = new ForwardedTcpipOpenData("localhost", 40000, "127.0.0.1", 1);
        var stream = new ForwardedStreamLocalOpenData("/tmp/s", "");
        var x11 = new X11OpenData("127.0.0.1", 1);
        ChannelOpenData[] all =
        [
            new SessionOpenData(), new DirectTcpipOpenData("h", 1, "h", 1), new DirectStreamLocalOpenData("/s", "", 0),
            tcp, stream, x11, new AuthAgentOpenData(),
        ];
        foreach (ChannelOpenData open in all)
        {
            Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, Open(client, open));
        }

        client.Layer.SendGlobalRequest(new TcpipForwardRequest("localhost", 8080), true);
        client.Layer.SendGlobalRequest(new TcpipForwardRequest("localhost", 0), true);
        client.Layer.SendGlobalRequest(new StreamLocalForwardRequest("/tmp/s"), true);
        Assert.Null(Open(client, tcp));
        Assert.NotNull(Open(client, chosen));
        client.Receive(new RequestSuccessMessage(default));
        client.Receive(new RequestSuccessMessage(new byte[] { 0, 0, 0x9C, 0x40 }));
        client.Receive(new RequestFailureMessage());
        Assert.Null(Open(client, tcp));
        Assert.Null(Open(client, chosen));
        Assert.NotNull(Open(client, stream));
        client.Layer.SendGlobalRequest(new CancelTcpipForwardRequest("localhost", 40000), false);
        Assert.NotNull(Open(client, chosen));
        Assert.Throws<ArgumentException>(() => client.Layer.SendGlobalRequest(new TcpipForwardRequest("localhost", 0), false));
    }

    [Fact]
    public void X11AndAgentChannelsNeedALiveSessionThatAskedForThem()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        var x11 = new X11OpenData("127.0.0.1", 1);
        uint c = client.Opens(new SessionOpenData());

        client.Layer.SendRequest(c, X11 with { SingleConnection = true }, true);
        client.Layer.SendRequest(c, new AuthAgentRequest(), true);
        client.Receive(new ChannelSuccessMessage(c));
        client.Receive(new ChannelFailureMessage(c));
        Assert.NotNull(Open(client, new AuthAgentOpenData()));
        Assert.Null(Open(client, x11));
        Assert.NotNull(Open(client, x11));

        uint d = client.Opens(new SessionOpenData());
        client.Layer.SendRequest(d, X11, false);
        client.Layer.SendRequest(d, new AuthAgentRequest(), false);
        Assert.Null(Open(client, x11));
        Assert.Null(Open(client, x11));
        Assert.Null(Open(client, new AuthAgentOpenData()));
        client.Layer.CloseChannel(d);
        Assert.NotNull(Open(client, x11));
        Assert.NotNull(Open(client, new AuthAgentOpenData()));
    }

    [Fact]
    public void AClientRefusesTheServersRequests()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        uint c = client.Opens(new SessionOpenData());
        client.Receive(new ChannelRequestMessage(c, true, new ExecRequest("id"u8.ToArray())));
        client.Receive(new ChannelRequestMessage(c, true, new ShellRequest()));
        Assert.Equal([SshMessageNumber.ChannelFailure, SshMessageNumber.ChannelFailure], client.TakeNumbers());
        client.Receive(new GlobalRequestMessage(true, new TcpipForwardRequest("localhost", 1)));
        client.Receive(new GlobalRequestMessage(true, new NoMoreSessionsRequest()));
        Assert.Equal([SshMessageNumber.RequestFailure, SshMessageNumber.RequestFailure], client.TakeNumbers());
        Assert.Empty(client.Events);
        client.Receive(new GlobalRequestMessage(false, new HostKeysRequest([new byte[] { 1 }])));
        Assert.IsType<HostKeysRequest>(client.Next<GlobalRequestReceived>().Request);
    }

    [Fact]
    public void KeepAliveRepliesStayInsideTheEngine()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        client.Layer.SendKeepAlive();
        client.Layer.SendGlobalRequest(new StreamLocalForwardRequest("/s"), true);
        client.Layer.SendKeepAlive();
        client.Receive(new RequestFailureMessage());
        client.Receive(new RequestSuccessMessage(default));
        client.Receive(new RequestFailureMessage());
        Assert.True(client.Next<GlobalReplyReceived>().Success);
        Assert.Empty(client.Events);
    }

    // What Dropbear 2019.78 does with a server's hostkeys-00@openssh.com.
    [Fact]
    public void OneFailureIsLetPassForEachGlobalRequestThatAskedForNoReply()
    {
        var server = new ConnectionTestHost(SshRole.Server);
        server.Layer.SendGlobalRequest(new HostKeysRequest([new byte[] { 1 }]), false);
        server.Receive(new RequestFailureMessage());
        Assert.Empty(server.Events);
        Assert.Null(server.Error);
        Assert.Throws<SshProtocolException>(() => server.Receive(new RequestFailureMessage()));
    }

    [Theory]
    [InlineData("*", "", true)]
    [InlineData("a*c?e", "abbbcde", true)]
    [InlineData("a*c?e", "abbbce", false)]
    [InlineData("*ab", "aab", true)]
    [InlineData("", "a", false)]
    public void Wildcards(string pattern, string text, bool matches) =>
        Assert.Equal(matches, PolicyRules.Matches(pattern, text, ignoreCase: false));

    [Fact]
    public void EngineCommandsBeforeAuthenticationThrow()
    {
        using var engine = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = "test",
            Algorithms = RecursiveAI.OneSsh.Algorithms.SshAlgorithms.Default(SshRole.Client),
        });
        Assert.Throws<InvalidOperationException>(() => engine.OpenChannel(new SessionOpenData()));
        Assert.Throws<InvalidOperationException>(() => engine.SendGlobalRequest(new NoMoreSessionsRequest(), false));
    }
}
