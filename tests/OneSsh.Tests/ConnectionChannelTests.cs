using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

public sealed class ConnectionChannelTests
{
    private static readonly SshSessionPolicy Everything = new()
    {
        AllowShell = true,
        AllowExec = true,
        AllowPty = true,
        Subsystems = ["sftp"],
        AcceptEnvironment = ["LANG", "LC_*"],
        AllowAgentForwarding = true,
        AllowX11Forwarding = true,
        LocalForwarding = [new SshForwardRule("*", null)],
        RemoteForwarding = [new SshForwardRule("*", null)],
        LocalStreamForwarding = ["*"],
        RemoteStreamForwarding = ["*"],
    };

    private static (ConnectionTestHost Client, ConnectionTestHost Server, uint ClientId, uint ServerId) Session(SshLimits? limits = null)
    {
        var client = new ConnectionTestHost(SshRole.Client, limits: limits);
        var server = new ConnectionTestHost(SshRole.Server, Everything, limits);
        uint clientId = client.Layer.OpenChannel(new SessionOpenData());
        ConnectionTestHost.Pump(client, server);
        uint serverId = server.Next<ChannelOpenRequested>().Channel;
        server.Layer.AcceptChannel(serverId);
        ConnectionTestHost.Pump(client, server);
        client.Next<ChannelOpened>();
        return (client, server, clientId, serverId);
    }

    [Fact]
    public void NothingIsAcceptedBeforeAuthentication()
    {
        var server = new ConnectionTestHost(SshRole.Server, authenticated: false);
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelOpenMessage(0, 1000, 1000, new SessionOpenData())));
        Assert.Empty(server.Events);
        Assert.Empty(server.Sent);
    }

    [Fact]
    public void ASessionRunsFromOpenToClose()
    {
        (ConnectionTestHost client, ConnectionTestHost server, uint c, uint s) = Session();
        client.Layer.SendRequest(c, new EnvRequest("LANG", "C"), true);
        client.Layer.SendRequest(c, new PtyRequest("xterm", 80, 24, 0, 0, SshTerminalModes.Encode([new SshTerminalMode(42, 1)])), true);
        client.Layer.SendRequest(c, new ExecRequest("id"u8.ToArray()), true);
        ConnectionTestHost.Pump(client, server);
        for (int i = 0; i < 3; i++)
        {
            Assert.True(server.Next<ChannelRequestReceived>().WantReply);
            server.Layer.ReplyToRequest(s, true);
        }

        client.Layer.SendRequest(c, new WindowChangeRequest(100, 30, 0, 0), false);
        client.Layer.SendRequest(c, new SignalRequest("INT"), false);
        client.Layer.SendRequest(c, new BreakRequest(500), true);
        Assert.Equal(3, client.Layer.SendData(c, "abc"u8, null));
        client.Layer.SendEof(c);
        ConnectionTestHost.Pump(client, server);
        for (int i = 0; i < 3; i++)
        {
            Assert.True(client.Next<ChannelReplyReceived>().Success);
        }

        Assert.IsType<WindowChangeRequest>(server.Next<ChannelRequestReceived>().Request);
        Assert.IsType<SignalRequest>(server.Next<ChannelRequestReceived>().Request);
        Assert.IsType<BreakRequest>(server.Next<ChannelRequestReceived>().Request);
        server.Layer.ReplyToRequest(s, true);
        server.Next<ChannelDataReceived>();
        server.Next<ChannelEofReceived>();
        server.Layer.ConsumeData(s, 3);

        Assert.Equal(3, server.Layer.SendData(s, "out"u8, null));
        Assert.Equal(3, server.Layer.SendData(s, "err"u8, 1));
        server.Layer.SendRequest(s, new ExitStatusRequest(7), false);
        server.Layer.SendRequest(s, new ExitSignalRequest("TERM", false, "", ""), false);
        server.Layer.SendEof(s);
        server.Layer.CloseChannel(s);
        ConnectionTestHost.Pump(client, server);

        Assert.True(client.Next<ChannelReplyReceived>().Success);
        client.Next<ChannelDataReceived>();
        client.Next<ChannelDataReceived>();
        Assert.Equal(new uint?[] { null, 1 }, client.Data.Select(d => d.Type));
        Assert.Equal(7u, Assert.IsType<ExitStatusRequest>(client.Next<ChannelRequestReceived>().Request).Status);
        Assert.IsType<ExitSignalRequest>(client.Next<ChannelRequestReceived>().Request);
        client.Next<ChannelEofReceived>();
        client.Next<ChannelClosed>();
        server.Next<ChannelClosed>();
        Assert.Empty(client.Events);
        Assert.Empty(server.Events);
        Assert.Equal(0, client.Layer.ChannelCount);
        Assert.Equal(0, server.Layer.ChannelCount);
    }

    [Fact]
    public void RepliesGoOutInRequestOrderAcrossAppAndEngineDecisions()
    {
        var server = new ConnectionTestHost(SshRole.Server, Everything);
        uint s = server.PeerOpens(new SessionOpenData());
        server.Receive(new ChannelRequestMessage(s, true, new EnvRequest("LANG", "C")));
        server.Receive(new ChannelRequestMessage(s, true, new UnknownChannelRequest("x@example.com", default)));
        server.Receive(new ChannelRequestMessage(s, true, new SubsystemRequest("sftp")));
        server.Receive(new ChannelRequestMessage(s, true, new EnvRequest("PATH", "/")));

        // The refusals are decided already but wait behind the first request.
        Assert.Empty(server.Sent);
        server.Layer.ReplyToRequest(s, true);
        Assert.Equal([SshMessageNumber.ChannelSuccess, SshMessageNumber.ChannelFailure], server.TakeNumbers());
        server.Layer.ReplyToRequest(s, false);
        Assert.Equal([SshMessageNumber.ChannelFailure, SshMessageNumber.ChannelFailure], server.TakeNumbers());
        Assert.Throws<InvalidOperationException>(() => server.Layer.ReplyToRequest(s, true));
        Assert.Null(server.Error);
    }

    [Fact]
    public void ManyRequestsAreMatchedUpToTheLimit()
    {
        var limits = new SshLimits { MaxPendingRequests = 8 };
        (ConnectionTestHost client, ConnectionTestHost server, uint c, uint s) = Session(limits);
        for (int i = 0; i < 8; i++)
        {
            client.Layer.SendRequest(c, new EnvRequest("LC_" + i, "v"), true);
            client.Layer.SendGlobalRequest(new TcpipForwardRequest("localhost", (uint)(2000 + i)), true);
        }

        Assert.Throws<InvalidOperationException>(() => client.Layer.SendRequest(c, new ShellRequest(), true));
        Assert.Throws<InvalidOperationException>(() => client.Layer.SendGlobalRequest(new NoMoreSessionsRequest(), true));
        ConnectionTestHost.Pump(client, server);
        for (int i = 0; i < 8; i++)
        {
            server.Layer.ReplyToRequest(s, i % 2 == 0);
            server.Layer.ReplyToGlobalRequest(i % 3 == 0, default);
        }

        ConnectionTestHost.Pump(client, server);
        var channel = new List<bool>();
        var global = new List<bool>();
        while (client.Events.TryDequeue(out SshEvent? e))
        {
            if (e is ChannelReplyReceived reply)
            {
                channel.Add(reply.Success);
            }
            else
            {
                global.Add(((GlobalReplyReceived)e).Success);
            }
        }

        Assert.Equal(Enumerable.Range(0, 8).Select(i => i % 2 == 0), channel);
        Assert.Equal(Enumerable.Range(0, 8).Select(i => i % 3 == 0), global);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void APeerWithTooManyUnansweredRequestsIsDisconnected(bool global)
    {
        var server = new ConnectionTestHost(SshRole.Server, Everything, new SshLimits { MaxPendingRequests = 4 });
        uint s = server.PeerOpens(new SessionOpenData());
        for (int i = 0; i < 5; i++)
        {
            if (global)
            {
                server.Receive(new GlobalRequestMessage(true, new TcpipForwardRequest("localhost", 2000)));
            }
            else
            {
                server.Receive(new ChannelRequestMessage(s, true, new EnvRequest("LANG", "C")));
            }
        }

        Assert.IsType<SshProtocolException>(server.Error);
    }

    [Fact]
    public void APeerThatDoesNotReadItsRepliesIsDisconnected()
    {
        var server = new ConnectionTestHost(SshRole.Server);
        server.PendingOutputBytes = server.Limits.MaxBufferedBytes + (2 * 1024 * 1024);
        server.Receive(new GlobalRequestMessage(true, new UnknownGlobalRequest("x@example.com", default)));
        Assert.IsType<SshProtocolException>(server.Error);
        Assert.Empty(server.Sent);
    }

    [Fact]
    public void UnknownRequestsAndChannelTypesAreRefusedNotFatal()
    {
        foreach (SshRole role in new[] { SshRole.Client, SshRole.Server })
        {
            var host = new ConnectionTestHost(role, Everything);
            host.Receive(new ChannelOpenMessage(5, 100, 100, new UnknownChannelOpenData("tun@openssh.com", new byte[8])));
            ChannelOpenFailureMessage failure = ChannelOpenFailureMessage.Read(Assert.Single(host.TakeSent()));
            Assert.Equal(SshChannelOpenFailureReason.UnknownChannelType, failure.Reason);
            Assert.Equal(5u, failure.RecipientChannel);
            host.Receive(new GlobalRequestMessage(true, new UnknownGlobalRequest("x@example.com", default)));
            host.Receive(new GlobalRequestMessage(true, new KeepAliveRequest()));
            host.Receive(new GlobalRequestMessage(false, new UnknownGlobalRequest("x@example.com", default)));
            Assert.Equal([SshMessageNumber.RequestFailure, SshMessageNumber.RequestFailure], host.TakeNumbers());
            Assert.Null(host.Error);
        }
    }

    [Theory]
    [InlineData(SshMessageNumber.ChannelSuccess)]
    [InlineData(SshMessageNumber.ChannelFailure)]
    [InlineData(SshMessageNumber.ChannelOpenConfirmation)]
    [InlineData(SshMessageNumber.ChannelOpenFailure)]
    [InlineData(SshMessageNumber.RequestSuccess)]
    [InlineData(SshMessageNumber.RequestFailure)]
    public void AnAnswerNothingAskedForIsAViolation(SshMessageNumber number)
    {
        var client = new ConnectionTestHost(SshRole.Client);
        uint c = client.Opens(new SessionOpenData());
        ISshMessage message = number switch
        {
            SshMessageNumber.ChannelSuccess => new ChannelSuccessMessage(c),
            SshMessageNumber.ChannelFailure => new ChannelFailureMessage(c),
            SshMessageNumber.ChannelOpenConfirmation => new ChannelOpenConfirmationMessage(c, 1, 1, 1),
            SshMessageNumber.ChannelOpenFailure => new ChannelOpenFailureMessage(c, SshChannelOpenFailureReason.None, "", ""),
            SshMessageNumber.RequestSuccess => new RequestSuccessMessage(default),
            _ => new RequestFailureMessage(),
        };
        Assert.Throws<SshProtocolException>(() => client.Receive(message));
    }

    [Fact]
    public void MessagesForChannelsNotOpenAreViolations()
    {
        var server = new ConnectionTestHost(SshRole.Server, Everything);
        Assert.Throws<SshProtocolException>(() => server.PeerData(0, 1));
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelCloseMessage(9)));

        // Offered but not accepted: the peer has no number for it yet.
        server.Receive(new ChannelOpenMessage(1, 100, 100, new SessionOpenData()));
        uint offered = server.Next<ChannelOpenRequested>().Channel;
        Assert.Throws<SshProtocolException>(() => server.PeerData(offered, 1));
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelRequestMessage(offered, true, new ShellRequest())));
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelCloseMessage(offered)));
        Assert.Throws<SshProtocolException>(() => server.Layer.Receive([101]));
    }

    [Fact]
    public void ChannelNumbersAreNotReusedAndLateCommandsDoNothing()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        uint first = client.Opens(new SessionOpenData());
        client.Layer.CloseChannel(first);
        client.Layer.CloseChannel(first);
        Assert.Equal([SshMessageNumber.ChannelClose], client.TakeNumbers());
        Assert.Equal(1, client.Layer.ChannelCount);
        client.Receive(new ChannelCloseMessage(first));
        client.Next<ChannelClosed>();
        Assert.Empty(client.Sent);

        uint second = client.Opens(new SessionOpenData());
        Assert.NotEqual(first, second);
        Assert.Throws<InvalidOperationException>(() => client.Layer.SendData(first, "x"u8, null));
        client.Layer.SendEof(first);
        client.Layer.ConsumeData(first, 100);
        client.Layer.SendRequest(first, new ShellRequest(), true);
        client.Layer.ReplyToRequest(first, true);
        client.Layer.AcceptChannel(first);
        client.Layer.CloseChannel(first);
        Assert.Empty(client.Sent);
        Assert.Throws<InvalidOperationException>(() => client.Layer.SendEof(1000));
    }

    [Fact]
    public void ACommandRacingThePeersCloseNeverFailsWorseThanInvalidOperation()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        uint c = client.Opens(new SessionOpenData());
        client.Receive(new ChannelCloseMessage(c));
        client.TakeSent();

        // ChannelClosed is queued but not read yet; a new channel meanwhile gets another number.
        Assert.NotEqual(c, client.Layer.OpenChannel(new SessionOpenData()));
        client.TakeSent();
        Assert.Throws<InvalidOperationException>(() => client.Layer.SendData(c, "x"u8, null));
        client.Layer.SendEof(c);
        client.Layer.SendRequest(c, new ShellRequest(), true);
        client.Layer.ConsumeData(c, 1);
        client.Layer.CloseChannel(c);
        Assert.Empty(client.Sent);
        Assert.Equal(c, client.Next<ChannelClosed>().Channel);
    }

    [Fact]
    public void AMaximumPacketSizeOfZeroIsAViolation()
    {
        var server = new ConnectionTestHost(SshRole.Server, Everything);
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelOpenMessage(1, 100, 0, new SessionOpenData())));
        var client = new ConnectionTestHost(SshRole.Client);
        uint c = client.Layer.OpenChannel(new SessionOpenData());
        Assert.Throws<SshProtocolException>(() => client.Receive(new ChannelOpenConfirmationMessage(c, 1, 100, 0)));
    }

    [Fact]
    public void APeerCloseIsAnsweredAndNothingMoreIsSent()
    {
        var server = new ConnectionTestHost(SshRole.Server, Everything);
        uint s = server.PeerOpens(new SessionOpenData());
        server.Receive(new ChannelRequestMessage(s, true, new ShellRequest()));
        server.Receive(new ChannelCloseMessage(s));
        Assert.Equal([SshMessageNumber.ChannelClose], server.TakeNumbers());
        server.Layer.ReplyToRequest(s, true);
        Assert.Empty(server.Sent);
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelCloseMessage(s)));
    }

    [Fact]
    public void AfterOurCloseWhatWasInFlightIsDropped()
    {
        var server = new ConnectionTestHost(SshRole.Server, Everything);
        uint s = server.PeerOpens(new SessionOpenData());
        server.Layer.CloseChannel(s);
        server.TakeSent();
        server.PeerData(s, 10);
        server.Receive(new ChannelRequestMessage(s, true, new ShellRequest()));
        server.Receive(new ChannelWindowAdjustMessage(s, 5));
        server.Receive(new ChannelEofMessage(s));
        Assert.Empty(server.Events);
        Assert.Empty(server.Sent);
        server.Receive(new ChannelCloseMessage(s));
        server.Next<ChannelClosed>();
        Assert.Equal(0, server.Layer.ChargedBytes);
    }

    [Fact]
    public void AChannelClosedWhileOpeningIsClosedOnConfirmation()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        uint c = client.Layer.OpenChannel(new SessionOpenData());
        client.Layer.CloseChannel(c);
        client.TakeSent();
        client.Receive(new ChannelOpenConfirmationMessage(c, 9, 100, 100));
        Assert.Equal([SshMessageNumber.ChannelClose], client.TakeNumbers());
        Assert.Empty(client.Events);
        client.Receive(new ChannelCloseMessage(c));
        client.Next<ChannelClosed>();
    }

    [Fact]
    public void ARefusedOpenIsReportedAndReleased()
    {
        var client = new ConnectionTestHost(SshRole.Client);
        uint c = client.Layer.OpenChannel(new DirectTcpipOpenData("host", 80, "127.0.0.1", 1));
        client.Receive(new ChannelOpenFailureMessage(c, SshChannelOpenFailureReason.ConnectFailed, "no route", ""));
        Assert.Equal(SshChannelOpenFailureReason.ConnectFailed, client.Next<ChannelOpenFailed>().Reason);
        Assert.Equal(0, client.Layer.ChannelCount);
        Assert.Equal(0, client.Layer.ChargedBytes);
    }

    [Fact]
    public void TheChannelLimitHoldsInBothDirections()
    {
        var client = new ConnectionTestHost(SshRole.Client, limits: new SshLimits { MaxChannels = 2 });
        client.Opens(new SessionOpenData());
        client.Opens(new SessionOpenData());
        SshChannelOpenException error = Assert.Throws<SshChannelOpenException>(() => client.Layer.OpenChannel(new SessionOpenData()));
        Assert.Equal(SshChannelOpenFailureReason.ResourceShortage, error.Reason);
    }
}
