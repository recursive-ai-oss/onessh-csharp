using System.Threading;
using OneSsh.Tests;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests.Advisories;

/// <summary>Weaknesses of authentication that SSH implementations have had, from their advisories.</summary>
public sealed class AuthenticationAdvisoryTests
{
    public static TheoryData<string> EarlyMessages() => ["channel-open", "exec", "global-forward", "data", "userauth-success", "pk-ok"];

    /// <summary>A server given the client's part to play or a connection message before login (CVE-2018-10933 in libssh,
    /// CVE-2018-7750 and CVE-2018-1000805 in Paramiko, CVE-2025-32433 in Erlang/OTP): the connection ends, the application hears
    /// nothing.</summary>
    [Theory]
    [MemberData(nameof(EarlyMessages))]
    public void AClientCannotSkipTheLogin(string message)
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));

        attack.SendPayload(message switch
        {
            "channel-open" => new ChannelOpenMessage(0, 1000, 1000, new SessionOpenData()).ToPayload(),
            "exec" => new ChannelRequestMessage(0, true, new ExecRequest("id"u8.ToArray())).ToPayload(),
            "global-forward" => new GlobalRequestMessage(true, new TcpipForwardRequest("localhost", 8080)).ToPayload(),
            "data" => Attack.Payload(w => new ChannelDataMessage(0, "x"u8).Write(w)),
            "userauth-success" => new UserAuthSuccessMessage().ToPayload(),
            _ => new UserAuthPkOkMessage("ssh-ed25519", new byte[] { 1 }).ToPayload(),
        });

        attack.AssertProtocolError();
        Assert.DoesNotContain(attack.Events, e => e is ChannelOpenRequested or ChannelRequestReceived or GlobalRequestReceived or Protocol.Authenticated);
    }

    /// <summary>"none" asks the application like any other method and succeeds only if it says so; the built-in authenticators
    /// never do.</summary>
    [Fact]
    public async Task NoneIsRefusedByTheBuiltInAuthenticators()
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));
        attack.Send(new UserAuthRequestMessage("alice", "ssh-connection", new NoneAuthMethod()));
        SshAuthenticationAttempt none = Assert.Single(attack.Events.OfType<AuthenticationRequested>()).Attempt;
        Assert.IsType<SshNoneAttempt>(none);

        ISshAuthenticator[] all =
        [
            SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>("")),
            SshAuthenticators.Password((user, _, _) => ValueTask.FromResult<SshPrincipal?>(new SshPrincipal(user))),
            SshAuthenticators.CertificateAuthorities(TestHostKey.Ed25519Key().PublicKey),
        ];
        foreach (ISshAuthenticator authenticator in all)
        {
            Assert.DoesNotContain("none", authenticator.Methods);
            Assert.Same(SshAuthenticationResult.Reject, await authenticator.AuthenticateAsync(none, TestContext.Current.CancellationToken));
        }
    }

    /// <summary>Offering a public key proves nothing. An application that takes the question for a login, the mistake behind
    /// CVE-2024-45337 in Go, is stopped by the engine.</summary>
    [Fact]
    public void AKeyOfferedAndNotProvedNeverLogsIn()
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));
        attack.Send(new UserAuthRequestMessage("alice", "ssh-connection",
            new PublicKeyAuthMethod("ssh-ed25519", TestHostKey.Ed25519Key().PublicKey.Blob)));
        var attempt = Assert.IsType<SshPublicKeyAttempt>(Assert.Single(attack.Events.OfType<AuthenticationRequested>()).Attempt);
        Assert.False(attempt.IsSignatureVerified);

        Assert.Throws<InvalidOperationException>(() => attack.Engine.AcceptAuthentication(SshSessionPolicy.None));
        Assert.Throws<InvalidOperationException>(() => attack.Engine.AcceptPartialAuthentication(["password"]));
        attack.Pump();

        Assert.DoesNotContain((byte)52, attack.Answers);
    }

    /// <summary>A signature that does not verify, or cannot even be read, never reaches the application as a key proved
    /// (CVE-2023-2283 in libssh took a failed check for a passed one).</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(83)]
    public void ABadSignatureNeverReachesTheApplication(int length)
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));

        attack.Send(new UserAuthRequestMessage("alice", "ssh-connection",
            new PublicKeyAuthMethod("ssh-ed25519", TestHostKey.Ed25519Key().PublicKey.Blob, new byte[length])));

        Assert.Empty(attack.Events.OfType<AuthenticationRequested>());
        Assert.Equal((byte)51, attack.Answers.Last());
    }

    /// <summary>The user or the service changed part way (CVE-2018-15473 style probing and the rogue session of
    /// CVE-2023-46446): the connection ends rather than carry state from one name to another.</summary>
    [Theory]
    [InlineData("root", "ssh-connection")]
    [InlineData("alice", "ssh-userauth")]
    public void TheUserAndServiceCannotChange(string user, string service)
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));
        attack.Login("alice");
        attack.Engine.AcceptPartialAuthentication(["password"]);
        attack.Resume();

        attack.Send(new UserAuthRequestMessage(user, service, new PasswordAuthMethod("secret"u8.ToArray())));

        attack.AssertProtocolError();
        Assert.Single(attack.Events.OfType<AuthenticationRequested>());
    }

    /// <summary>In a login of two steps the second cannot be swapped for another method, and "none" no longer asks.</summary>
    [Fact]
    public void ASecondStepCannotBeSidestepped()
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));
        attack.Login("alice");
        attack.Engine.AcceptPartialAuthentication(["keyboard-interactive"]);
        attack.Resume();

        attack.Login("alice");
        attack.Send(new UserAuthRequestMessage("alice", "ssh-connection", new NoneAuthMethod()));

        Assert.Single(attack.Events.OfType<AuthenticationRequested>());
        Assert.DoesNotContain((byte)52, attack.Answers);
    }

    /// <summary>One credential does not count as two factors.</summary>
    [Fact]
    public async Task TheSameCredentialDoesNotPassTwice()
    {
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(TestKeys.Ed25519())],
            Authenticator = SshAuthenticators.Password((user, _, _) => ValueTask.FromResult<SshPrincipal?>(new SshPrincipal(user))),
        };
        var authentication = new ServerAuthentication(new SshServerState(settings with { Authenticator = new TwoSteps() }), "test", null);
        var password = new SshPasswordAttempt("alice", new byte[32], "secret"u8.ToArray(), null);

        AuthenticationDecision first = await authentication.DecideAsync(password, TestContext.Current.CancellationToken);
        AuthenticationDecision second = await authentication.DecideAsync(password, TestContext.Current.CancellationToken);

        Assert.Equal(AuthenticationDecision.Kind.Partial, first.Action);
        Assert.Equal(AuthenticationDecision.Kind.Reject, second.Action);
    }

    /// <summary>Endless attempts, by password or by prompt rounds (CVE-2015-5600 in OpenSSH), run into the connection's limit.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GuessesPerConnectionAreFew(bool byPrompt)
    {
        using var attack = Attack.OnServer();
        attack.Send(new ServiceRequestMessage("ssh-userauth"));

        int guesses = 0;
        for (; guesses < 100 && !attack.Closed; guesses++)
        {
            attack.Send(new UserAuthRequestMessage("alice", "ssh-connection",
                byPrompt ? new KeyboardInteractiveAuthMethod() : new PasswordAuthMethod("guess"u8.ToArray())));
            if (!attack.Closed)
            {
                attack.Engine.RejectAuthentication();
                attack.Resume();
            }
        }

        Assert.True(attack.Closed);
        Assert.InRange(guesses, 1, 7);
    }

    /// <summary>A server that claims success before anything was tried, or during a key query, is not believed.</summary>
    [Fact]
    public void AClientDoesNotTakeAnUnaskedSuccess()
    {
        using var attack = Attack.OnClient();

        attack.Send(new UserAuthSuccessMessage());

        attack.AssertProtocolError();
        Assert.DoesNotContain(attack.Events, e => e is Protocol.Authenticated);
    }

    /// <summary>Counts from a server's prompt message, the source of integer overflows in libssh2 (CVE-2019-3857 and -3863).</summary>
    [Fact]
    public void AHugePromptCountIsAProtocolError()
    {
        using var attack = Attack.OnClient(new SshClientEngineOptions
        {
            UserName = "victim",
            Credentials = [new SshKeyboardInteractiveCredential((_, _, _, _) => default)],
            Algorithms = TestPeer.Algorithms(SshRole.Client),
        });
        attack.Send(new ServiceAcceptMessage("ssh-userauth"));

        attack.SendPayload(Attack.Payload(w =>
        {
            w.WriteByte(60);
            w.WriteString("");
            w.WriteString("");
            w.WriteString("");
            w.WriteUInt32(uint.MaxValue);
        }));

        attack.AssertProtocolError();
    }

    private sealed class TwoSteps : ISshAuthenticator
    {
        public System.Collections.Immutable.ImmutableArray<string> Methods => ["password"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SshAuthenticationResult.Partial("password"));
    }
}
