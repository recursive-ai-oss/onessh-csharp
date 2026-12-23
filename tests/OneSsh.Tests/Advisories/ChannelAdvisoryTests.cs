using OneSsh.Tests;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests.Advisories;

/// <summary>Weaknesses of channels, forwards and names that SSH implementations have had, from their advisories.</summary>
public sealed class ChannelAdvisoryTests
{
    private static readonly SshSessionPolicy Sessions = new() { AllowExec = true, AllowShell = true };

    private static Attack WithSession(SshSessionPolicy policy)
    {
        var attack = Attack.Authenticated(policy);
        attack.Send(new ChannelOpenMessage(0, 1000, 32768, new SessionOpenData()));
        attack.Engine.AcceptChannel(Assert.Single(attack.Events.OfType<ChannelOpenRequested>()).Channel);
        attack.Pump();
        return attack;
    }

    /// <summary>A window raised past 2^32 - 1 would wrap (RFC 4254 §5.2).</summary>
    [Fact]
    public void AWindowCannotBeMadeToOverflow()
    {
        using Attack attack = WithSession(Sessions);
        uint channel = attack.Events.OfType<ChannelOpenRequested>().Single().Channel;

        attack.Send(new ChannelWindowAdjustMessage(channel, uint.MaxValue));

        attack.AssertProtocolError();
    }

    /// <summary>Data past the window, or larger than a packet may be, would take memory nobody granted.</summary>
    [Theory]
    [InlineData(40_000, 1)]
    [InlineData(32_768, 100)]
    public void DataBeyondTheWindowIsRefused(int size, int count)
    {
        using Attack attack = WithSession(Sessions);
        uint channel = attack.Events.OfType<ChannelOpenRequested>().Single().Channel;
        byte[] data = Attack.Payload(w => new ChannelDataMessage(channel, new byte[size]).Write(w));

        for (int i = 0; i < count && !attack.Closed; i++)
        {
            attack.SendPayload(data);
        }

        attack.AssertProtocolError();
        Assert.InRange(attack.Events.OfType<ChannelDataReceived>().Count(), 0, 2 * 1024 * 1024 / 32_768);
    }

    /// <summary>Messages for a channel that was never opened (the unchecked exit signal and data of CVE-2019-3862 and its
    /// relatives).</summary>
    [Theory]
    [InlineData("data")]
    [InlineData("adjust")]
    [InlineData("close")]
    [InlineData("success")]
    public void AChannelThatDoesNotExistIsRefused(string message)
    {
        using var attack = Attack.Authenticated(Sessions);

        attack.SendPayload(message switch
        {
            "data" => Attack.Payload(w => new ChannelDataMessage(7, "x"u8).Write(w)),
            "adjust" => new ChannelWindowAdjustMessage(uint.MaxValue, 1).ToPayload(),
            "close" => new ChannelCloseMessage(7).ToPayload(),
            _ => new ChannelSuccessMessage(7).ToPayload(),
        });

        attack.AssertProtocolError();
    }

    /// <summary>The X11 names and cookie reach xauth on a server (CVE-2016-3115 in OpenSSH): only plain names and hexadecimal
    /// pass.</summary>
    [Theory]
    [InlineData("MIT-MAGIC-COOKIE-1\nremove :10", "00ff")]
    [InlineData("MIT-MAGIC-COOKIE-1", "00ff\nadd :0 . 00")]
    [InlineData("MIT-MAGIC-COOKIE-1", "$(id)")]
    public void AnX11RequestCannotCarryACommand(string protocol, string cookie)
    {
        using Attack attack = WithSession(Sessions with { AllowX11Forwarding = true });
        uint channel = attack.Events.OfType<ChannelOpenRequested>().Single().Channel;

        attack.Send(new ChannelRequestMessage(channel, true, new X11Request(false, protocol, cookie, 0)));

        Assert.Empty(attack.Events.OfType<ChannelRequestReceived>());
        // Refused as a request, or already as a message that is not well formed.
        Assert.True(attack.Closed || attack.Answers.Last() == 100);
    }

    /// <summary>A policy without them refuses the forwards of every kind, agent and X11 among them (CVE-2025-32728 in OpenSSH
    /// left two on).</summary>
    [Fact]
    public void NoForwardingMeansNone()
    {
        using Attack attack = WithSession(Sessions);
        uint channel = attack.Events.OfType<ChannelOpenRequested>().Single().Channel;

        attack.Send(new ChannelRequestMessage(channel, true, new X11Request(false, "MIT-MAGIC-COOKIE-1", "00ff", 0)));
        attack.Send(new ChannelRequestMessage(channel, true, new AuthAgentRequest()));
        attack.Send(new ChannelOpenMessage(1, 1000, 1000, new DirectTcpipOpenData("localhost", 22, "", 0)));
        attack.Send(new ChannelOpenMessage(2, 1000, 1000, new DirectStreamLocalOpenData("/run/x", "", 0)));
        attack.Send(new GlobalRequestMessage(true, new TcpipForwardRequest("localhost", 8080)));
        attack.Send(new GlobalRequestMessage(true, new StreamLocalForwardRequest("/run/y")));

        Assert.Empty(attack.Events.OfType<ChannelRequestReceived>());
        Assert.Empty(attack.Events.OfType<GlobalRequestReceived>());
        Assert.Single(attack.Events.OfType<ChannelOpenRequested>());
    }

    /// <summary>A server may open on a client only what the client asked for: no session, no agent, no display.</summary>
    [Theory]
    [InlineData("session")]
    [InlineData("auth-agent")]
    [InlineData("x11")]
    [InlineData("forwarded-tcpip")]
    public void AServerCannotHelpItselfToTheClient(string type)
    {
        using var attack = Attack.OnClient();
        attack.Send(new ServiceAcceptMessage("ssh-userauth"));
        attack.Send(new UserAuthSuccessMessage());

        attack.Send(new ChannelOpenMessage(0, 1000, 1000, type switch
        {
            "session" => new SessionOpenData(),
            "auth-agent" => new AuthAgentOpenData(),
            "x11" => new X11OpenData("127.0.0.1", 1),
            _ => new ForwardedTcpipOpenData("localhost", 22, "127.0.0.1", 1),
        }));

        Assert.Empty(attack.Events.OfType<ChannelOpenRequested>());
        Assert.Equal((byte)92, attack.Answers.Last());
    }

    /// <summary>Host and user names that would act in a shell or in a ProxyCommand (CVE-2023-51385, CVE-2025-61984 and -61985 in
    /// OpenSSH) are refused before any configuration is read.</summary>
    [Theory]
    [InlineData("host`id`", "user")]
    [InlineData("host;id", "user")]
    [InlineData("-oProxyCommand=id", "user")]
    [InlineData("host\nid", "user")]
    [InlineData("host\0", "user")]
    [InlineData("host", "user\nid")]
    [InlineData("host", "$(id)")]
    [InlineData("host", "-l")]
    public void ANameThatWouldRunSomethingIsRefused(string host, string user) =>
        Assert.Throws<ArgumentException>(() => ConfigTokens.CheckDestination(new SshConfigRequest { Host = host, UserName = user, LocalUserName = "me", HomeDirectory = "/nowhere" }));
}
