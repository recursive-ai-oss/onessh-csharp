using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace OneSsh.Tests;

/// <summary>A client facing a server that does not follow the script.</summary>
public class ClientStateTests
{
    private static void Violates(Action action) => Assert.Equal(SshDisconnectReason.ProtocolError, Assert.Throws<SshProtocolException>(action).Reason);

    private static UserAuthFailureMessage Failure(params string[] methods) => new(methods, PartialSuccess: false);

    /// <summary>A client whose "none" request is on the wire.</summary>
    private static Side Asked(params SshCredential[] credentials)
    {
        Side client = Side.Client(null, credentials);
        client.Take();
        client.Receive(new ServiceAcceptMessage("ssh-userauth"));
        client.Take();
        return client;
    }

    [Fact]
    public void SuccessNobodyAskedForFailsClosed()
    {
        Side client = Side.Client(null, SshCredential.Password("secret"));
        Violates(() => client.Receive(new UserAuthSuccessMessage()));
        Assert.Null(client.Host.CompletedUser);

        // While the caller is being asked, and again once the credential is given up.
        Side asking = Asked(SshCredential.Password("secret"));
        asking.Receive(Failure("password"));
        Violates(() => asking.Receive(new UserAuthSuccessMessage()));
        Violates(() => asking.Receive(Failure("password")));
        Assert.Null(asking.Host.CompletedUser);
    }

    [Fact]
    public void AKeyQueryCannotSucceedOrBeAnsweredWithAnotherKey()
    {
        using var key = TestKeys.Ed25519();
        using var other = TestKeys.Ed25519();
        Side client = Asked(SshCredential.Key(key));
        client.Receive(Failure("publickey"));
        client.Take();

        Violates(() => client.Receive(new UserAuthSuccessMessage()));
        Violates(() => client.Receive(new UserAuthPkOkMessage("ssh-ed25519", SshCredential.Key(other).PublicKey.Blob)));
        Violates(() => client.Receive(new UserAuthPkOkMessage("rsa-sha2-256", SshCredential.Key(key).PublicKey.Blob)));
        Violates(() => client.Receive(new UserAuthInfoRequestMessage("", "", "", [new SshPrompt("?", false)])) );
        Assert.Null(client.Host.CompletedUser);
        Assert.Empty(client.Host.Events);
    }

    [Fact]
    public void Number60OutsideAnExchangeAndClientMessagesAreRefused()
    {
        Side client = Asked();
        Violates(() => client.Receive(new UserAuthPkOkMessage("ssh-ed25519", new byte[] { 1 })));
        Violates(() => client.Receive(new UserAuthRequestMessage("a", "ssh-connection", new NoneAuthMethod())));
        Violates(() => client.Receive(new UserAuthInfoResponseMessage([])));
        Violates(() => client.Receive(new ServiceAcceptMessage("ssh-userauth")));

        Side early = Side.Client(null);
        Violates(() => early.Receive(new ServiceAcceptMessage("ssh-connection")));
        Violates(() => early.Receive(Failure("password")));
    }

    [Fact]
    public void EndlessQuestionsAndBannersEnd()
    {
        var interactive = new SshKeyboardInteractiveCredential((_, _, _, _) => throw new InvalidOperationException());
        Side client = Asked(interactive);
        client.Receive(Failure("keyboard-interactive"));
        var prompts = new UserAuthInfoRequestMessage("", "", "", []);
        Violates(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                client.Receive(prompts);
                client.Layer.RespondToPrompts([]);
                client.Host.Events.Clear();
            }
        });

        Side flooded = Asked();
        Violates(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                flooded.Receive(new UserAuthBannerMessage("hello"));
            }
        });
        Assert.Equal(64, flooded.Host.Events.Count);

        Side wordy = Asked();
        Violates(() => wordy.Receive(new UserAuthBannerMessage(new string('x', 70000))));
    }

    [Fact]
    public void PartialSuccessWithoutEndRunsOutOfCredentials()
    {
        Side client = Asked(SshCredential.Password("a"), SshCredential.Password("b"));
        var partial = new UserAuthFailureMessage(["password"], PartialSuccess: true);
        client.Receive(partial);
        client.Layer.ProvidePassword("a"u8);
        client.Receive(partial);
        client.Layer.ProvidePassword("b"u8);
        client.Receive(partial);
        Assert.IsType<SshAuthenticationException>(client.Host.Error);
    }

    [Fact]
    public void AnswersMustMatchTheQuestion()
    {
        var interactive = new SshKeyboardInteractiveCredential((_, _, _, _) => throw new InvalidOperationException());
        Side client = Asked(interactive);
        Assert.Throws<InvalidOperationException>(() => client.Layer.ProvidePassword("x"u8));
        Assert.Throws<InvalidOperationException>(() => client.Layer.ProvideSignature([1]));
        Assert.Throws<InvalidOperationException>(() => client.Layer.SkipCredential());
        Assert.Throws<InvalidOperationException>(() => client.Layer.ProvideGssapiToken([1], complete: false, default));

        client.Receive(Failure("keyboard-interactive"));
        client.Take();
        client.Receive(new UserAuthInfoRequestMessage("", "", "", [new SshPrompt("?", false)]));
        byte[] wiped = [1, 2, 3];
        Assert.Throws<ArgumentException>(() => client.Layer.RespondToPrompts([wiped, [4]]));
        Assert.Equal(new byte[3], wiped);
        Assert.Empty(client.Host.Sent);
        client.Layer.RespondToPrompts([[5]]);
        Assert.Equal(61, client.Take()[0]);
    }

    [Fact]
    public void MessagesAfterSuccessAreIgnored()
    {
        Side client = Asked();
        client.Receive(new UserAuthSuccessMessage());
        Assert.Equal("alice", client.Host.CompletedUser);

        client.Receive(new UserAuthSuccessMessage());
        client.Receive(Failure("password"));
        client.Receive(new UserAuthBannerMessage("late"));
        Assert.Null(client.Host.Error);
        Assert.Empty(client.Host.Events);
        Assert.Empty(client.Host.Sent);
    }

    [Fact]
    public void TheClientDeadlineEndsASilentServer()
    {
        Side client = Asked();
        client.Host.Now = SshLimits.Default.AuthenticationTimeout;
        client.Layer.Advance();
        Assert.IsType<SshDisconnectedException>(client.Host.Error);
    }

    [Fact]
    public void NoConnectionMessageReachesALayerBeforeSuccess()
    {
        using var engine = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [],
            AuthenticationMethods = ["password"],
            Algorithms = RecursiveAI.OneSsh.Algorithms.SshAlgorithms.Default(SshRole.Server),
        });
        engine.BeginAuthentication();
        for (int number = 80; number <= 127; number++)
        {
            Violates(() => engine.Dispatch([(byte)number, 0, 0, 0, 0]));
        }
    }
}
