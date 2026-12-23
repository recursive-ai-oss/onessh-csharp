using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Gssapi;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>The message sequences of gssapi-with-mic (RFC 4462 §3), with no security context behind them.</summary>
public sealed class GssapiStateTests
{
    private const string Method = "gssapi-with-mic";
    private static readonly byte[] Token = [1, 2, 3];

    private static Side Server(SshLimits? limits = null) => Side.ReadyServer([Method, "password"], limits);

    private static GssapiWithMicAuthMethod Offer(params ReadOnlyMemory<byte>[] mechanisms) =>
        new(mechanisms.Length > 0 ? mechanisms : [Kerberos.Mechanism]);

    private static Side Exchanging()
    {
        Side server = Server();
        server.Request(Offer(new byte[] { 6, 1, 0 }, Kerberos.Mechanism));
        Assert.Equal(Kerberos.Mechanism.ToArray(), UserAuthGssapiResponseMessage.Read(server.Take()).Mechanism.ToArray());
        return server;
    }

    private static void SendToken(Side server, byte[]? token = null) => server.Receive(new UserAuthGssapiTokenMessage(token ?? Token));

    private static Side Established()
    {
        Side server = Exchanging();
        SendToken(server);
        Assert.True(server.Event<GssapiTokenReceived>().IsFirst);
        server.Layer.AcceptGssapiToken([], complete: true);
        Assert.Empty(server.Host.Sent);
        return server;
    }

    private static void Refused(Side server)
    {
        Assert.False(server.TakeFailure().PartialSuccess);
        Assert.Equal(Method, Assert.Single(server.Host.Refusals).Method);
        Assert.Null(server.Host.CompletedUser);
        Assert.Empty(server.Host.Events);
        Assert.False(server.Host.Paused);
    }

    [Fact]
    public void TheMicCoversWhatTheStandardNamesAndOnlyTheApplicationAccepts()
    {
        Side server = Established();
        server.Receive(new UserAuthGssapiMicMessage(new byte[] { 9 }));
        GssapiMicReceived mic = server.Event<GssapiMicReceived>();

        // string session identifier, byte 50, string user, string service, string method (RFC 4462 §3.5).
        byte[] session = server.Host.SessionId.ToArray();
        byte[] expected =
        [
            0, 0, 0, (byte)session.Length, .. session, 50, 0, 0, 0, 5, .. "alice"u8, 0, 0, 0, 14, .. "ssh-connection"u8,
            0, 0, 0, 15, .. "gssapi-with-mic"u8,
        ];
        Assert.Equal(expected, mic.AuthenticationData.ToArray());
        Assert.Throws<InvalidOperationException>(() => server.Layer.Accept(SshSessionPolicy.None));

        server.Layer.CompleteGssapi("alice@EXAMPLE.COM");
        Assert.Equal("alice@EXAMPLE.COM", server.Attempt<SshGssapiAttempt>().PrincipalName);
        Assert.Null(server.Host.CompletedUser);
        server.Layer.Accept(SshSessionPolicy.None);
        Assert.Equal("alice", server.Host.CompletedUser);
    }

    [Fact]
    public void NobodyIsCompletedWithoutAMicToVerify()
    {
        Side server = Established();
        Assert.Throws<InvalidOperationException>(() => server.Layer.CompleteGssapi("alice@EXAMPLE.COM"));
        server.Receive(new UserAuthGssapiMicMessage(new byte[] { 9 }));
        server.Event<GssapiMicReceived>();
        server.Layer.FailGssapi("the MIC does not verify");
        Refused(server);
        Assert.Throws<InvalidOperationException>(() => server.Layer.CompleteGssapi("alice@EXAMPLE.COM"));
    }

    [Fact]
    public void AMicBeforeTheContextIsEstablishedFails()
    {
        Side server = Exchanging();
        server.Receive(new UserAuthGssapiMicMessage(new byte[] { 9 }));
        Refused(server);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACompletionWithoutAMicFails(bool established)
    {
        Side server = established ? Established() : Exchanging();
        server.Receive(new UserAuthGssapiExchangeCompleteMessage());
        Refused(server);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(Kerberos.MaxTokenBytes + 1)]
    public void TokensHaveABoundedSize(int size)
    {
        Side server = Exchanging();
        SendToken(server, new byte[size]);
        Refused(server);
    }

    [Fact]
    public void AnExchangeHasABoundedNumberOfRounds()
    {
        Side server = Exchanging();
        for (int round = 0; round < Kerberos.MaxRounds; round++)
        {
            SendToken(server);
            server.Event<GssapiTokenReceived>();
            server.Layer.AcceptGssapiToken([7], complete: false);
            UserAuthGssapiTokenMessage.Read(server.Take());
        }

        SendToken(server);
        Refused(server);
    }

    [Fact]
    public void AFloodAfterARefusalEndsTheConnection()
    {
        Side server = Exchanging();
        SendToken(server, []);
        server.Take();

        // What a client had already sent for the exchange is let pass, a bounded number of times.
        SendToken(server);
        server.Receive(new UserAuthGssapiMicMessage(Token));
        Assert.Empty(server.Host.Sent);
        Assert.Null(server.Host.Error);
        for (int i = 0; i < 200 && server.Host.Error is null; i++)
        {
            SendToken(server);
        }

        Assert.Equal(SshDisconnectReason.NoMoreAuthMethodsAvailable, server.Host.Reason);
        Assert.Empty(server.Host.Events);
    }

    [Fact]
    public void RepeatedExchangesAreBounded()
    {
        Side server = Server();
        int requests = 0;
        while (server.Host.Error is null && requests < 200)
        {
            server.Request(Offer());
            server.Host.Sent.Clear();
            requests++;
        }

        Assert.InRange(requests, 1, 65);
    }

    [Fact]
    public void TheClientsErrorTokenIsNotAnswered()
    {
        Side server = Exchanging();
        server.Receive(new UserAuthGssapiErrorTokenMessage(Token));
        Assert.Empty(server.Host.Sent);
        server.Receive(new UserAuthGssapiMicMessage(Token));
        Assert.Empty(server.Host.Sent);
        Assert.Empty(server.Host.Events);
    }

    [Fact]
    public void ANewRequestDiscardsTheExchange()
    {
        Side server = Established();
        server.Request(new KeyboardInteractiveAuthMethod());
        server.Host.Sent.Clear();
        Assert.Throws<SshProtocolException>(() => server.Receive(new UserAuthGssapiMicMessage(Token)));
    }

    [Fact]
    public void GssapiMessagesNeedAnExchange()
    {
        Side server = Server();
        Assert.Throws<SshProtocolException>(() => SendToken(server));
        Assert.Throws<SshProtocolException>(() => server.Receive(new UserAuthGssapiMicMessage(Token)));
    }

    [Fact]
    public void OnlyKerberosIsChosen()
    {
        Side server = Server();

        // SPNEGO and NTLM.
        server.Request(Offer(
            new byte[] { 6, 6, 0x2B, 6, 1, 5, 5, 2 }, new byte[] { 6, 10, 0x2B, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10 }));
        Refused(server);
    }

    [Theory]
    [InlineData("")]
    [InlineData("60")]
    [InlineData("6000")]
    [InlineData("608206092a864886f712010202")]
    [InlineData("606606062b0601050502")]
    [InlineData("4e544c4d5353500001000000")]
    [InlineData("60850000000009 06092a864886f712010202")]
    public void OnlyAKerberosTokenReachesTheSystemLibrary(string hex) =>
        Assert.False(Kerberos.IsInitialToken(Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal))));

    [Fact]
    public void AKerberosTokenIsKnown() =>
        Assert.True(Kerberos.IsInitialToken([0x60, 0x82, 0x01, 0x00, .. Kerberos.Mechanism.Span, 1, 0]));

    // The client, waiting for the server to answer its request.
    private static Side Client()
    {
        Side client = Side.Client(null, new SshGssapiCredential());
        client.Receive(new ServiceAcceptMessage("ssh-userauth"));
        client.Host.Sent.Clear();
        client.Receive(new UserAuthFailureMessage([Method], PartialSuccess: false));
        client.Take();
        return client;
    }

    [Fact]
    public void TheClientTakesNoSuccessBeforeItsMic()
    {
        Side client = Client();
        Assert.Throws<SshProtocolException>(() => client.Receive(new UserAuthSuccessMessage()));
        client.Receive(new UserAuthGssapiResponseMessage(Kerberos.Mechanism));
        client.Event<GssapiTokenRequired>();
        client.Layer.ProvideGssapiToken([1], complete: false, default);
        Assert.Throws<SshProtocolException>(() => client.Receive(new UserAuthSuccessMessage()));
        Assert.Null(client.Host.CompletedUser);
    }

    [Fact]
    public void TheClientRefusesAMechanismItDidNotOffer()
    {
        Side client = Client();
        Assert.Throws<SshProtocolException>(() => client.Receive(new UserAuthGssapiResponseMessage(new byte[] { 6, 1, 0 })));
    }

    [Fact]
    public void TheClientBoundsTheServersTokens()
    {
        Side client = Client();
        client.Receive(new UserAuthGssapiResponseMessage(Kerberos.Mechanism));
        client.Event<GssapiTokenRequired>();
        client.Layer.ProvideGssapiToken([1], complete: false, default);
        Assert.Throws<SshProtocolException>(() => client.Receive(new UserAuthGssapiTokenMessage(default)));
        Assert.Throws<SshProtocolException>(() =>
        {
            for (int round = 0; round <= Kerberos.MaxRounds; round++)
            {
                client.Receive(new UserAuthGssapiTokenMessage(Token));
                client.Event<GssapiTokenRequired>();
                client.Layer.ProvideGssapiToken([1], complete: false, default);
            }
        });
    }

    [Fact]
    public void ASkippedCredentialSaysWhy()
    {
        Side client = Client();
        client.Receive(new UserAuthGssapiResponseMessage(Kerberos.Mechanism));
        client.Event<GssapiTokenRequired>();
        client.Layer.SkipCredential("there is no ticket.");
        var error = Assert.IsType<SshAuthenticationException>(client.Host.Error);
        Assert.Contains("there is no ticket.", error.Message, StringComparison.Ordinal);
        Assert.Equal([Method], error.MethodsTried);
    }
}
