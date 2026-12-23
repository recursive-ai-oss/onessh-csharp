using System.Collections.Immutable;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Connection;
using EngineLink = global::OneSsh.Tests.EngineLink;

namespace RecursiveAI.OneSsh.Tests;

/// <summary><c>ChannelTimeout</c> in the engine, with the clock given by the test.</summary>
public class ChannelTimeoutTests
{
    private static TimeSpan Seconds(double value) => TimeSpan.FromSeconds(value);

    private static ConnectionTestHost Client(params (string Type, int Idle)[] timeouts) =>
        new(SshRole.Client, timeouts: [.. timeouts.Select(t => new SshChannelTimeout(t.Type, Seconds(t.Idle)))]);

    private static List<(uint Channel, string Type, TimeSpan Idle)> At(ConnectionTestHost client, double seconds)
    {
        client.Events.Clear();
        client.Now = Seconds(seconds);
        client.Layer.Advance();
        return [.. client.Events.OfType<ChannelTimedOut>().Select(e => (e.Channel, e.ChannelType, e.Idle))];
    }

    // One channel of the kind asked for, opened by the side that opens it in real use.
    private static uint Open(ConnectionTestHost client, string kind)
    {
        switch (kind)
        {
            case "session":
                return client.Opens(new SessionOpenData());
            case "session:shell":
            case "session:command":
            case "session:subsystem:sftp":
                uint session = client.Opens(new SessionOpenData());
                ChannelRequest request = kind switch
                {
                    "session:shell" => new ShellRequest(),
                    "session:command" => new ExecRequest("id"u8.ToArray()),
                    _ => new SubsystemRequest("sftp"),
                };
                client.Layer.SendRequest(session, request, false);
                return session;
            case "direct-tcpip":
                return client.Opens(new DirectTcpipOpenData("host", 80, "127.0.0.1", 1));
            case "direct-streamlocal@openssh.com":
                return client.Opens(new DirectStreamLocalOpenData("/s", "", 0));
            case "forwarded-tcpip":
                client.Layer.SendGlobalRequest(new TcpipForwardRequest("localhost", 1234), false);
                return client.PeerOpens(new ForwardedTcpipOpenData("localhost", 1234, "127.0.0.1", 1));
            case "forwarded-streamlocal@openssh.com":
                client.Layer.SendGlobalRequest(new StreamLocalForwardRequest("/s"), false);
                return client.PeerOpens(new ForwardedStreamLocalOpenData("/s", ""));
            default:
                uint owner = client.Opens(new SessionOpenData());
                client.Layer.SendRequest(
                    owner, kind == "x11-connection" ? new X11Request(false, "MIT-MAGIC-COOKIE-1", "00", 0) : new AuthAgentRequest(), false);
                return client.PeerOpens(kind == "x11-connection" ? new X11OpenData("127.0.0.1", 1) : new AuthAgentOpenData());
        }
    }

    [Theory]
    [InlineData("session", "session")]
    [InlineData("session:shell", "session:shell")]
    [InlineData("session:command", "session:command")]
    [InlineData("session:subsystem:sftp", "session:subsystem:sftp")]
    [InlineData("session:subsystem:*", "session:subsystem:sftp")]
    [InlineData("session:*", "session:command")]
    [InlineData("direct-tcpip", "direct-tcpip")]
    [InlineData("direct-*", "direct-streamlocal@openssh.com")]
    [InlineData("direct-streamlocal@openssh.com", "direct-streamlocal@openssh.com")]
    [InlineData("forwarded-tcpip", "forwarded-tcpip")]
    [InlineData("forwarded-streamlocal@openssh.com", "forwarded-streamlocal@openssh.com")]
    [InlineData("x11-connection", "x11-connection")]
    [InlineData("agent-connection", "agent-connection")]
    [InlineData("*", "direct-tcpip")]
    public void AnIdleChannelOfAMatchedTypeIsClosedAtItsDeadline(string pattern, string kind)
    {
        ConnectionTestHost client = Client((pattern, 10));
        uint id = Open(client, kind);
        // The session that asked for X11 or an agent has its own type, which only "*" would also match.
        Assert.Equal(Seconds(10), client.Layer.NextDeadline);
        Assert.Empty(At(client, 9.999));
        client.TakeSent();

        Assert.Equal([(id, kind, Seconds(10))], At(client, 10));
        Assert.Equal([SshMessageNumber.ChannelClose], client.TakeNumbers());
        Assert.Null(client.Layer.NextDeadline);
    }

    [Theory]
    [InlineData("session:shell", "session:command")]
    [InlineData("direct-tcpip", "forwarded-tcpip")]
    [InlineData("Session", "session")]
    public void ATypeThatIsNotNamedHasNoLimit(string pattern, string kind)
    {
        ConnectionTestHost client = Client((pattern, 10));
        Open(client, kind);

        Assert.Null(client.Layer.NextDeadline);
        Assert.Empty(At(client, 1000));
    }

    [Fact]
    public void TheFirstEntryThatMatchesWins()
    {
        ConnectionTestHost client = Client(("direct-tcpip", 20), ("direct-*", 5), ("*", 7));
        uint tcp = Open(client, "direct-tcpip");
        uint local = Open(client, "direct-streamlocal@openssh.com");

        Assert.Equal([(local, "direct-streamlocal@openssh.com", Seconds(5))], At(client, 5));
        Assert.Empty(At(client, 19));
        Assert.Equal([(tcp, "direct-tcpip", Seconds(20))], At(client, 20));
    }

    [Fact]
    public void WhatASessionRunsOverridesItsNameOnlyWhereAnEntryMatches()
    {
        ConnectionTestHost client = Client(("session:shell", 30), ("session", 10));
        uint shell = Open(client, "session:shell");
        uint command = Open(client, "session:command");

        Assert.Equal([(command, "session", Seconds(10))], At(client, 10));
        Assert.Equal([(shell, "session:shell", Seconds(30))], At(client, 30));
    }

    [Fact]
    public void TrafficEitherWayStartsAChannelsTimeAgain()
    {
        ConnectionTestHost client = Client(("direct-tcpip", 10));
        uint id = Open(client, "direct-tcpip");
        client.Now = Seconds(8);
        client.Layer.SendData(id, "a"u8, null);
        Assert.Empty(At(client, 17));
        client.PeerData(id, 1);

        Assert.Empty(At(client, 26.9));
        Assert.Equal([(id, "direct-tcpip", Seconds(10))], At(client, 27));
    }

    [Fact]
    public void GlobalCoversAllChannelsTogether()
    {
        ConnectionTestHost client = Client(("global", 10));
        uint first = Open(client, "direct-tcpip");
        uint second = Open(client, "direct-streamlocal@openssh.com");
        client.Now = Seconds(8);
        client.Layer.SendData(second, "a"u8, null);
        Assert.Equal(Seconds(18), client.Layer.NextDeadline);
        Assert.Empty(At(client, 17.9));

        Assert.Equal([(first, "global", Seconds(10)), (second, "global", Seconds(10))], At(client, 18).Order().ToList());
    }

    [Fact]
    public void GlobalIsItsOwnEntryAndIsNotMatchedByAWildcard()
    {
        ConnectionTestHost client = Client(("*", 30), ("global", 10));
        uint id = Open(client, "direct-tcpip");

        Assert.Equal([(id, "global", Seconds(10))], At(client, 10));
    }

    [Fact]
    public void APacedKeystrokeCountsAsTraffic()
    {
        ImmutableArray<SshChannelTimeout> timeouts = [new("session", Seconds(1))];
        using var link = new EngineLink(TimeSpan.FromMilliseconds(20), timeouts: timeouts);
        uint channel = link.Shell(terminal: true);
        for (int i = 0; i < 5; i++)
        {
            link.Run(600);
            // As the driver does before sending, so that the engine knows the time.
            link.Client.Advance(link.Now);
            link.Type(channel, "a");
        }

        link.Run(900);
        Assert.DoesNotContain(link.ClientSaw, e => e is ChannelTimedOut);
        link.Run(200);
        Assert.Single(link.ClientSaw.OfType<ChannelTimedOut>());
    }
}
