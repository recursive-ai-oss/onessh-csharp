using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;
using Xunit;

namespace OneSsh.Tests.Server;

public class ServerStagesTests
{
    private static readonly SshPasswordHashParameters Cheap = new() { MemoryKiB = 64, Passes = 1, Parallelism = 1 };

    private sealed class Sink : ISshAuditSink
    {
        public List<SshAuditEvent> Events { get; } = [];

        public void Record(SshAuditEvent auditEvent) => Events.Add(auditEvent);
    }

    private sealed class Authenticator(Func<SshAuthenticationAttempt, CancellationToken, ValueTask<SshAuthenticationResult>> decide) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["password", "publickey", "keyboard-interactive"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
            decide(attempt, cancellationToken);

        public static Authenticator Returning(SshAuthenticationResult result) => new((_, _) => ValueTask.FromResult(result));
    }

    private static SshServerSettings Settings(ISshAuthenticator? authenticator = null, ISshAuditSink? sink = null) => new()
    {
        HostKeys = [new SshHostKey(PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true))],
        Authenticator = authenticator ?? Authenticator.Returning(SshAuthenticationResult.Reject),
        Audit = sink,
    };

    private static SshPasswordAttempt Password(string user, string password) =>
        new(user, new byte[32], Encoding.UTF8.GetBytes(password), null);

    private static SshPublicKeyAttempt PublicKey(bool signed) =>
        new("alice", new byte[32], Fixtures.Key("user"), null, "ssh-ed25519", signed);

    private static ServerAuthentication Stage(SshServerSettings settings) =>
        new(new SshServerState(settings), "id", new IPEndPoint(IPAddress.Loopback, 1));

    [Fact]
    public async Task ThePasswordListAcceptsOnlyTheRightPassword()
    {
        using SshPasswordList list = new SshPasswordList(Cheap).Add("alice", "right");
        Assert.IsType<SshAuthenticationAccepted>(await list.AuthenticateAsync(Password("alice", "right"), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await list.AuthenticateAsync(Password("alice", "wrong"), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await list.AuthenticateAsync(Password("mallory", "right"), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await list.AuthenticateAsync(Password("", ""), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await list.AuthenticateAsync(new SshPasswordAttempt("alice", new byte[32], "right"u8.ToArray(), "new"u8.ToArray()), CancellationToken.None));
        Assert.True(list.Remove("alice"));
        Assert.Same(SshAuthenticationResult.Reject, await list.AuthenticateAsync(Password("alice", "right"), CancellationToken.None));
    }

    [Fact]
    public void StoredVerifiersMustCostTheSameAsTheList()
    {
        using var list = new SshPasswordList(Cheap);
        string good = RecursiveAI.OneCrypto.Primitives.Argon2Phc.Hash(RecursiveAI.OneCrypto.Primitives.Argon2Type.Argon2id, "p"u8, 64, 1, 1);
        list.AddVerifier("alice", good);
        string dearer = RecursiveAI.OneCrypto.Primitives.Argon2Phc.Hash(RecursiveAI.OneCrypto.Primitives.Argon2Type.Argon2id, "p"u8, 128, 1, 1);
        Assert.Throws<ArgumentException>(() => list.AddVerifier("bob", dearer));
        Assert.Equal((65536, 3, 4), (new SshPasswordHashParameters().MemoryKiB, new SshPasswordHashParameters().Passes, new SshPasswordHashParameters().Parallelism));
    }

    [Fact]
    public async Task AnAcceptedAttemptGetsThePrincipalsPolicyNarrowed()
    {
        var sink = new Sink();
        SshServerSettings settings = Settings(
            Authenticator.Returning(SshAuthenticationResult.Accept(new SshPrincipal("ada"), new SshSessionPolicy { AllowExec = true, AllowPty = true })),
            sink) with
        {
            Authorize = (principal, _) => ValueTask.FromResult(new SshSessionPolicy
            {
                AllowExec = principal.Name == "ada",
                AllowShell = true,
                Environment = ImmutableDictionary<string, string>.Empty.Add("TOKEN", "s3cret"),
            }),
        };
        ServerAuthentication stage = Stage(settings);
        AuthenticationDecision decision = await stage.DecideAsync(Password("alice", "hunter2"), CancellationToken.None);
        Assert.Equal(AuthenticationDecision.Kind.Accept, decision.Action);
        Assert.True(decision.Policy is { AllowExec: true, AllowShell: false, AllowPty: false });
        stage.Granted(decision);

        var attempt = Assert.IsType<SshAuthenticationAudit>(sink.Events[0]);
        Assert.True(attempt is { UserName: "alice", Method: "password", Accepted: true });
        var granted = Assert.IsType<SshPolicyAudit>(sink.Events[1]);
        Assert.Equal("", granted.Policy.Environment["TOKEN"]);
        Assert.DoesNotContain("s3cret", string.Join(' ', sink.Events));
        Assert.DoesNotContain("hunter2", string.Join(' ', sink.Events));
    }

    [Fact]
    public async Task APublicKeyQueryNeverAuthenticates()
    {
        var sink = new Sink();
        ServerAuthentication stage = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.Accept(new SshPrincipal("ada"))), sink));
        Assert.Equal(AuthenticationDecision.Kind.AcceptPublicKey, (await stage.DecideAsync(PublicKey(signed: false), CancellationToken.None)).Action);
        Assert.True(Assert.IsType<SshAuthenticationAudit>(Assert.Single(sink.Events)).IsQuery);
    }

    [Fact]
    public async Task RestrictionsOfPartialStepsStayWithTheConnection()
    {
        int step = 0;
        ServerAuthentication stage = Stage(Settings(new Authenticator((_, _) => ValueTask.FromResult(step++ == 0
            ? SshAuthenticationResult.Partial(new SshSessionPolicy { AllowExec = true }, "password")
            : SshAuthenticationResult.Accept(new SshPrincipal("ada"))))) with
        {
            Policy = new SshSessionPolicy { AllowExec = true, AllowShell = true },
        });
        AuthenticationDecision first = await stage.DecideAsync(PublicKey(signed: true), CancellationToken.None);
        Assert.Equal(AuthenticationDecision.Kind.Partial, first.Action);
        Assert.Equal(["password"], first.Methods);
        AuthenticationDecision second = await stage.DecideAsync(Password("alice", "p"), CancellationToken.None);
        Assert.True(second.Policy is { AllowExec: true, AllowShell: false });
    }

    [Fact]
    public async Task OneCredentialDoesNotCountTwice()
    {
        ServerAuthentication stage = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.Partial("publickey", "password"))));
        Assert.Equal(AuthenticationDecision.Kind.Partial, (await stage.DecideAsync(PublicKey(signed: true), CancellationToken.None)).Action);
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await stage.DecideAsync(PublicKey(signed: true), CancellationToken.None)).Action);
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await stage.DecideAsync(PublicKey(signed: false), CancellationToken.None)).Action);
        Assert.Equal(AuthenticationDecision.Kind.Partial, (await stage.DecideAsync(Password("alice", "a"), CancellationToken.None)).Action);
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await stage.DecideAsync(Password("alice", "b"), CancellationToken.None)).Action);
    }

    [Fact]
    public async Task AnAuthenticatorThatIgnoresTheFlagsStillNeedsATouch()
    {
        var untouched = new SshPublicKeyAttempt("alice", new byte[32], Fixtures.Key("user"), null, "sk-ssh-ed25519@openssh.com", true) { SecurityKeyFlags = 0 };
        ServerAuthentication careless = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.Accept(new SshPrincipal("ada")))));
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await careless.DecideAsync(untouched, CancellationToken.None)).Action);
        ServerAuthentication waived = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.AcceptWithoutTouch(new SshPrincipal("ada")))));
        Assert.Equal(AuthenticationDecision.Kind.Accept, (await waived.DecideAsync(untouched, CancellationToken.None)).Action);
    }

    [Fact]
    public async Task FaultsRefuseAndAHungAuthenticatorIsCancelled()
    {
        ServerAuthentication faulty = Stage(Settings(new Authenticator((_, _) => throw new InvalidOperationException("boom"))));
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await faulty.DecideAsync(Password("a", "b"), CancellationToken.None)).Action);

        ServerAuthentication unauthorized = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.Accept(new SshPrincipal("ada")))) with
        {
            Authorize = (_, _) => throw new InvalidOperationException("boom"),
        });
        Assert.Equal(AuthenticationDecision.Kind.Disconnect, (await unauthorized.DecideAsync(Password("a", "b"), CancellationToken.None)).Action);

        var never = new TaskCompletionSource<SshAuthenticationResult>();
        ServerAuthentication hung = Stage(Settings(new Authenticator((_, _) => new ValueTask<SshAuthenticationResult>(never.Task))));
        using var grace = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await hung.DecideAsync(Password("a", "b"), grace.Token));
    }

    [Fact]
    public async Task PromptsAndPasswordChangeOnlyAnswerTheirOwnMethods()
    {
        ServerAuthentication prompt = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.Prompt("n", "i"))));
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await prompt.DecideAsync(Password("a", "b"), CancellationToken.None)).Action);
        ServerAuthentication change = Stage(Settings(Authenticator.Returning(SshAuthenticationResult.ChangePassword("new one"))));
        Assert.Equal(AuthenticationDecision.Kind.ChangePassword, (await change.DecideAsync(Password("a", "b"), CancellationToken.None)).Action);
        Assert.Equal(AuthenticationDecision.Kind.Reject, (await change.DecideAsync(PublicKey(signed: true), CancellationToken.None)).Action);
    }

    [Fact]
    public async Task AnyTriesEachThatOffersTheMethod()
    {
        using SshPasswordList list = new SshPasswordList(Cheap).Add("alice", "right");
        ISshAuthenticator any = SshAuthenticators.Any(
            SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(Fixtures.Line("user"))), list);
        Assert.Equal(["publickey", "password"], any.Methods);
        Assert.IsType<SshAuthenticationAccepted>(await any.AuthenticateAsync(Password("alice", "right"), CancellationToken.None));
        Assert.IsType<SshAuthenticationAccepted>(await any.AuthenticateAsync(PublicKey(signed: true), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await any.AuthenticateAsync(new SshNoneAttempt("alice", new byte[32]), CancellationToken.None));
    }

    [Fact]
    public void RestrictNeverWidens()
    {
        var a = new SshSessionPolicy { AllowExec = true, ForcedCommand = "x", Subsystems = ["a", "b"], AcceptEnvironment = ["APP_*"], LocalForwarding = [new("*.example.com", 22)] };
        var b = new SshSessionPolicy { AllowExec = true, ForcedCommand = "y", Subsystems = ["b", "c"], AcceptEnvironment = ["*_X"], LocalForwarding = [new("db.example.com", null)] };
        SshSessionPolicy both = a.Restrict(b);
        Assert.False(both.AllowExec || both.AllowShell);
        Assert.Null(both.ForcedCommand);
        Assert.Empty(both.Subsystems);
        Assert.Empty(both.AcceptEnvironment);
        Assert.Equal([new SshForwardRule("db.example.com", 22)], both.LocalForwarding);
        Assert.Equal(["b"], a.Restrict(b with { ForcedCommand = null }).Subsystems);
        Assert.Equal("x", a.Restrict(b with { ForcedCommand = "x" }).ForcedCommand);
    }

    [Theory]
    [InlineData("*", "a*b?", true)]
    [InlineData("a*", "ab*", true)]
    [InlineData("a?", "a*", false)]
    [InlineData("a?", "ab", true)]
    [InlineData("ab", "a?", false)]
    [InlineData("*.example.com", "*.internal.example.com", true)]
    [InlineData("*.example.com", "*", false)]
    public void PatternContainment(string wide, string narrow, bool covers) => Assert.Equal(covers, SshPatterns.Covers(wide, narrow));

    [Fact]
    public void MaxStartupsDropsAtRandomThenAlways()
    {
        var limits = new SshServerLimits();
        Assert.Equal(0, SshServerState.DropPercent(limits, 9));
        Assert.Equal(30, SshServerState.DropPercent(limits, 10));
        Assert.Equal(65, SshServerState.DropPercent(limits, 55));
        Assert.Equal(100, SshServerState.DropPercent(limits, 100));

        int roll = 99;
        var state = new SshServerState(Settings() with { ServerLimits = new() { MaxStartupsBegin = 2, MaxStartupsFull = 4 } }, random: _ => roll);
        var admitted = Enumerable.Range(0, 4).Select(i => state.TryAdmit(out _)!).ToList();
        Assert.All(admitted, Assert.NotNull);
        Assert.Null(state.TryAdmit(out string? refusal));
        Assert.Equal("too many unauthenticated connections", refusal);

        admitted[0].Authenticated();
        admitted[1].Dispose();
        admitted[1].Dispose();
        roll = 0;
        Assert.Null(state.TryAdmit(out _));
        roll = 99;
        Assert.NotNull(state.TryAdmit(out _));
    }

    [Fact]
    public void ConnectionsAndSessionsPerPrincipalAreCapped()
    {
        var state = new SshServerState(Settings() with { ServerLimits = new() { MaxConnections = 1, MaxSessionsPerPrincipal = 2 } });
        using (SshServerState.Admission only = state.TryAdmit(out _)!)
        {
            only.Authenticated();
            Assert.Null(state.TryAdmit(out _));
        }

        Assert.NotNull(state.TryAdmit(out _));
        var ada = new SshPrincipal("ada");
        Assert.True(state.TryStartSession(ada));
        Assert.True(state.TryStartSession(ada));
        Assert.False(state.TryStartSession(ada));
        Assert.True(state.TryStartSession(new SshPrincipal("bob")));
        state.EndSession(ada);
        Assert.True(state.TryStartSession(ada));
        Assert.Throws<ArgumentException>(() => new SshServerState(Settings() with { HostKeys = [] }));
        Assert.Throws<ArgumentException>(() => new SshServerState(Settings() with { ServerLimits = new() { MaxStartupsBegin = 5, MaxStartupsFull = 4 } }));
    }

    private static readonly SshSessionHandler Exit = (_, _) => Task.FromResult(0);

    private static ServerSession Session(SshSessionPolicy? policy = null, bool handlers = true) => new(
        handlers
            ? Settings() with { Exec = Exit, Shell = Exit, Subsystems = ImmutableDictionary<string, SshSessionHandler>.Empty.Add("sftp", Exit) }
            : Settings(),
        policy ?? new SshSessionPolicy());

    [Fact]
    public void OneProgramStartsPerSession()
    {
        ServerSession session = Session();
        RequestOutcome first = session.Handle(new ExecRequest("ls \xff"u8.ToArray()), null);
        Assert.Equal(SshSessionKind.Exec, first.Start!.Kind);
        Assert.Equal("ls \xff"u8.ToArray(), first.Start.Command!.Value.ToArray());
        session.Started();
        Assert.False(session.Handle(new ShellRequest(), null).Success);
        Assert.False(session.Handle(new EnvRequest("A", "1"), null).Success);
        Assert.False(session.Handle(new PtyRequest("xterm", 80, 24, 0, 0, default), null).Success);
    }

    [Fact]
    public void RequestsWithoutAHandlerAreRefused()
    {
        Assert.False(Session(handlers: false).Handle(new ShellRequest(), null).Success);
        Assert.NotNull(Session(handlers: false).Handle(new ExecRequest("ls"u8.ToArray()), null).Refusal);
        Assert.False(Session().Handle(new SubsystemRequest("nope"), null).Success);
        Assert.Equal("sftp", Session().Handle(new SubsystemRequest("sftp"), null).Start!.Subsystem);
        Assert.False(Session().Handle(new AuthAgentRequest(), null).Success);
        Assert.False(Session().Handle(new SignalRequest("TERM"), null).Success);
    }

    [Theory]
    [InlineData("exec")]
    [InlineData("subsystem")]
    [InlineData("shell")]
    public void AForcedCommandReplacesAndKeepsTheOriginalApart(string asked)
    {
        var policy = new SshSessionPolicy { AllowExec = true, ForcedCommand = "backup" };
        ChannelRequest original = asked switch
        {
            "exec" => new ExecRequest("rm -rf /"u8.ToArray()),
            "subsystem" => new SubsystemRequest("sftp"),
            _ => new ShellRequest(),
        };
        byte[]? expected = asked switch { "exec" => "rm -rf /"u8.ToArray(), "subsystem" => "sftp"u8.ToArray(), _ => null };

        // Whether the core has already put the forced command in place or not, the result is the same.
        foreach ((ChannelRequest request, ChannelRequest? replaced) in new[] { (original, (ChannelRequest?)null), (new ExecRequest("backup"u8.ToArray()), original) })
        {
            ServerSession session = Session(policy);
            SessionStart start = session.Handle(request, replaced).Start!;
            Assert.Equal("backup"u8.ToArray(), start.Command!.Value.ToArray());
            Assert.Equal(expected, start.OriginalCommand?.ToArray());
            Assert.Equal(expected is null ? null : Encoding.UTF8.GetString(expected), session.Environment(start.OriginalCommand).GetValueOrDefault("SSH_ORIGINAL_COMMAND"));
        }
    }

    [Fact]
    public void TheEnvironmentIsBoundedAndTheServersValuesWin()
    {
        ServerSession session = Session(new SshSessionPolicy { Environment = ImmutableDictionary<string, string>.Empty.Add("B", "server") });
        Assert.True(session.Handle(new EnvRequest("A", "1"), null).Success);
        Assert.True(session.Handle(new EnvRequest("B", "client"), null).Success);
        Assert.True(session.Handle(new EnvRequest("SSH_ORIGINAL_COMMAND", "forged"), null).Success);
        Assert.False(session.Handle(new EnvRequest("A=B", "1"), null).Success);
        Assert.False(session.Handle(new EnvRequest("N", "a\0b"), null).Success);
        Assert.False(session.Handle(new EnvRequest("BIG", new string('x', 40_000)), null).Success);
        int accepted = Enumerable.Range(0, 1000).Count(i => session.Handle(new EnvRequest("V" + i, "1"), null).Success);
        Assert.Equal(125, accepted);
        ImmutableDictionary<string, string> environment = session.Environment(null);
        Assert.Equal("server", environment["B"]);
        Assert.False(environment.ContainsKey("SSH_ORIGINAL_COMMAND"));
    }

    [Fact]
    public void ATerminalFollowsWindowChanges()
    {
        ServerSession session = Session();
        Assert.False(session.Handle(new WindowChangeRequest(1, 1, 0, 0), null).Success);
        Assert.True(session.Handle(new PtyRequest("xterm", 80, 24, 0, 0, default), null).Success);
        Assert.False(session.Handle(new PtyRequest("xterm", 80, 24, 0, 0, default), null).Success);
        session.Handle(new WindowChangeRequest(100, 30, 0, 0), null);
        Assert.Equal((100u, 30u), (session.Terminal!.Columns, session.Terminal.Rows));
    }

    [Theory]
    [InlineData("rsa-sha2-256")]
    [InlineData("ecdsa-sha2-nistp384")]
    [InlineData("ecdsa-sha2-nistp384-cert-v01@openssh.com")]
    public async Task HostKeySignaturesAreSshSignatureBlobs(string algorithm)
    {
        using RSA rsa = RSA.Create(2048);
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        bool isRsa = algorithm.StartsWith("rsa", StringComparison.Ordinal);
        var key = new SshHostKey(isRsa ? PrivateKey.FromRsa(rsa) : PrivateKey.FromECDsa(ec));
        byte[] data = [1, 2, 3];
        byte[] blob = (await HostKeySignature.SignAsync([key], key.PublicKey.Blob, algorithm, data, CancellationToken.None))!;

        var reader = new SshReader(blob);
        Assert.Equal(isRsa ? algorithm : "ecdsa-sha2-nistp384", reader.ReadAscii());
        var body = new SshReader(reader.ReadString());
        reader.ThrowIfNotEmpty();
        if (isRsa)
        {
            Assert.True(rsa.VerifyData(data, body.Remaining, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        else
        {
            var fixedWidth = new byte[96];
            ReadOnlySpan<byte> r = body.ReadMpint();
            r.CopyTo(fixedWidth.AsSpan(48 - r.Length));
            ReadOnlySpan<byte> s = body.ReadMpint();
            s.CopyTo(fixedWidth.AsSpan(96 - s.Length));
            body.ThrowIfNotEmpty();
            Assert.True(ec.VerifyData(data, fixedWidth, HashAlgorithmName.SHA384));
        }

        Assert.Null(await HostKeySignature.SignAsync([key], new byte[] { 1 }, algorithm, data, CancellationToken.None));
        Assert.Null(await HostKeySignature.SignAsync([key], key.PublicKey.Blob, "ssh-ed25519", data, CancellationToken.None));
    }

    [Fact]
    public async Task AListenerStartsOnAFreePortAndStops()
    {
        SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), Settings(), TestContext.Current.CancellationToken);
        Assert.NotEqual(0, listener.LocalEndPoint.Port);
        await listener.DrainAsync(TestContext.Current.CancellationToken);
        Assert.True(listener.Completion.IsCompletedSuccessfully);
        await listener.StopAsync(TestContext.Current.CancellationToken);
        await listener.DisposeAsync();
    }
}
