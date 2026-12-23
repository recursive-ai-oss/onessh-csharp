using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>A server facing a client that does not follow the script.</summary>
public class ServerStateTests
{
    private static PasswordAuthMethod Password(string value = "secret") => new(TestKeys.Utf8(value));

    private static void Violates(Action action, SshDisconnectReason reason = SshDisconnectReason.ProtocolError) =>
        Assert.Equal(reason, Assert.Throws<SshProtocolException>(action).Reason);

    private static PublicKeyAuthMethod Query()
    {
        using var key = TestKeys.Ed25519();
        return new PublicKeyAuthMethod("ssh-ed25519", RecursiveAI.OneSsh.Client.SshCredential.Key(key).PublicKey.Blob);
    }

    // A security key's signature as PROTOCOL.u2f describes it, made by a software key standing in for the authenticator.
    private static PublicKeyAuthMethod SecurityKeyRequest(byte flags)
    {
        using var device = Ed25519PrivateKey.Generate();
        using var signer = PrivateKey.FromEd25519(device);
        using var blob = new SshWriter();
        blob.WriteString("sk-ssh-ed25519@openssh.com");
        blob.WriteString(RecursiveAI.OneSsh.Client.SshCredential.Key(signer).PublicKey.Ed25519Key.Span);
        blob.WriteString("ssh:");
        var method = new PublicKeyAuthMethod("sk-ssh-ed25519@openssh.com", blob.ToArray(), Array.Empty<byte>());
        var signed = new byte[69];
        SHA256.HashData("ssh:"u8, signed);
        signed[32] = flags;
        SHA256.HashData(SshSignatures.PublicKeySignedData(FakeHost.TestSessionId, "alice", "ssh-connection", method), signed.AsSpan(37));
        using var signature = new SshWriter();
        signature.WriteString("sk-ssh-ed25519@openssh.com");
        signature.WriteString(signer.Sign(signed, SignatureSpec.Ed25519()));
        signature.WriteByte(flags);
        signature.WriteUInt32(0);
        return method with { Signature = signature.ToArray() };
    }

    [Theory]
    [InlineData(1, false, true)]
    [InlineData(0, false, false)]
    [InlineData(0, true, true)]
    public void AnUntouchedSecurityKeyCountsOnlyWhereTheAcceptanceSaysSo(byte flags, bool allow, bool accepted)
    {
        Side server = Side.ReadyServer();
        server.Request(SecurityKeyRequest(flags));
        var attempt = Assert.IsType<SshPublicKeyAttempt>(server.Attempt());
        Assert.Equal(flags, attempt.SecurityKeyFlags);
        server.Layer.Accept(TestKeys.Policy, allow);
        Assert.Equal(accepted, server.Host.CompletedUser is not null);
        if (!accepted)
        {
            Assert.False(server.TakeFailure().PartialSuccess);
            Assert.Contains("not present", Assert.Single(server.Host.Refusals).Reason, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void AnUntouchedSecurityKeyIsNoPartialSuccess()
    {
        Side server = Side.ReadyServer();
        server.Request(SecurityKeyRequest(0));
        server.Attempt();
        server.Layer.AcceptPartial(["password"]);
        Assert.False(server.TakeFailure().PartialSuccess);
    }

    [Fact]
    public void RefusalsTheApplicationNeverSeesAreReported()
    {
        Side server = Side.ReadyServer(["publickey"]);
        server.Request(Password());
        AuthenticationAttemptRefused refused = Assert.Single(server.Host.Refusals);
        Assert.Equal(("alice", "password"), (refused.UserName, refused.Method));

        server.Take();
        PublicKeyAuthMethod forged = SecurityKeyRequest(1) with { Signature = new byte[] { 0 } };
        server.Request(forged);
        refused = server.Host.Refusals[^1];
        Assert.Equal("the signature does not verify", refused.Reason);
        Assert.StartsWith("SHA256:", refused.KeyFingerprint, StringComparison.Ordinal);
    }

    [Fact]
    public void ARefusedSha1SignatureNamesTheOptInForTheServersLog()
    {
        Side server = Side.ReadyServer();
        server.Request(new PublicKeyAuthMethod("ssh-rsa", new byte[] { 0 }));
        Assert.Contains("Algorithms = SshAlgorithms.Default(SshRole.Server).Add(\"ssh-rsa\") in SshServerSettings",
            Assert.Single(server.Host.Refusals).Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void NothingIsAcceptedBeforeTheServiceRequest()
    {
        Side server = Side.Server();
        Violates(() => server.Request(Password()));
        Violates(() => server.Receive(new UserAuthInfoResponseMessage([])));
        Violates(() => server.Receive(new UserAuthSuccessMessage()));
        Assert.Empty(server.Host.Sent);
        Assert.Empty(server.Host.Events);
    }

    [Fact]
    public void OnlyTheAuthenticationServiceIsOffered()
    {
        Side server = Side.Server();
        server.Receive(new ServiceRequestMessage("ssh-connection"));
        Assert.Equal(SshDisconnectReason.ServiceNotAvailable, server.Host.Reason);
        Assert.Empty(server.Host.Sent);

        Side ready = Side.ReadyServer();
        Violates(() => ready.Receive(new ServiceRequestMessage("ssh-userauth")));
    }

    [Theory]
    [InlineData("mallory", "ssh-connection", SshDisconnectReason.ProtocolError)]
    [InlineData("alice", "other-service", SshDisconnectReason.ProtocolError)]
    public void ChangingUserOrServiceDisconnects(string user, string service, SshDisconnectReason reason)
    {
        Side server = Side.ReadyServer();
        server.Request(Password());
        server.Layer.AcceptPartial(["publickey"]);
        server.Take();
        server.Host.Events.Clear();

        server.Request(Query(), user, service);

        Assert.Equal(reason, server.Host.Reason);
        Assert.Empty(server.Host.Events);
        Assert.Empty(server.Host.Sent);
        Assert.Null(server.Host.CompletedUser);
    }

    [Fact]
    public void UnknownServiceAndOverlongUserNameDisconnect()
    {
        Side server = Side.ReadyServer();
        server.Request(Password(), service: "ssh-frobnicate");
        Assert.Equal(SshDisconnectReason.ServiceNotAvailable, server.Host.Reason);

        Side other = Side.ReadyServer();
        other.Request(Password(), user: new string('a', 1025));
        Assert.Equal(SshDisconnectReason.IllegalUserName, other.Host.Reason);
        Assert.Empty(other.Host.Events);
    }

    [Fact]
    public void UnknownAndUnadvertisedMethodsGetTheListWithoutAskingTheApplication()
    {
        Side server = Side.ReadyServer(["publickey"]);
        foreach (AuthMethodData method in new AuthMethodData[]
        {
            new UnknownAuthMethod("frobnicate", new byte[] { 1, 2 }),
            new GssapiWithMicAuthMethod([new byte[] { 6, 0 }]),
            Password(),
            new KeyboardInteractiveAuthMethod(),
        })
        {
            server.Request(method);
            UserAuthFailureMessage failure = server.TakeFailure();
            Assert.Equal(["publickey"], failure.MethodsThatCanContinue);
            Assert.False(failure.PartialSuccess);
        }

        Assert.Empty(server.Host.Events);
    }

    [Fact]
    public void BadPublicKeyRequestsAreOrdinaryFailures()
    {
        using var key = TestKeys.Ed25519();
        ReadOnlyMemory<byte> blob = RecursiveAI.OneSsh.Client.SshCredential.Key(key).PublicKey.Blob;
        Side server = Side.ReadyServer(limits: new SshLimits { MaxAuthenticationAttempts = 100 });
        foreach (PublicKeyAuthMethod method in new PublicKeyAuthMethod[]
        {
            new("ssh-ed25519", new byte[] { 1, 2, 3 }),
            new("rsa-sha2-512", blob),
            new("ssh-rsa", blob),
            new("ssh-dss", blob),
            new("no-such-algorithm", blob),
            new("ssh-ed25519-cert-v01@openssh.com", blob),
            new("ssh-ed25519", blob, Signature: new byte[] { 0, 0 }),
            new("ssh-ed25519", blob, ServerHostKey: new byte[] { 1 }),
        })
        {
            server.Request(method);
            Assert.False(server.TakeFailure().PartialSuccess);
        }

        Assert.Empty(server.Host.Events);
    }

    [Fact]
    public void AQueryNeverAuthenticates()
    {
        Side server = Side.ReadyServer();
        server.Request(Query());
        Assert.False(server.Attempt<SshPublicKeyAttempt>().IsSignatureVerified);
        Assert.True(server.Host.Paused);

        Assert.Throws<InvalidOperationException>(() => server.Layer.Accept(TestKeys.Policy));
        Assert.Throws<InvalidOperationException>(() => server.Layer.AcceptPartial(["password"]));
        Assert.Null(server.Host.CompletedUser);
        Assert.Empty(server.Host.Sent);

        server.Layer.AcceptPublicKey();
        Assert.Equal(60, server.Take()[0]);
        Assert.Null(server.Host.CompletedUser);
    }

    [Fact]
    public void SuccessNeedsAnAttemptAndADecision()
    {
        Side server = Side.ReadyServer();
        Assert.Throws<InvalidOperationException>(() => server.Layer.Accept(TestKeys.Policy));
        Assert.Throws<InvalidOperationException>(() => server.Layer.AcceptPublicKey());
        Assert.Throws<InvalidOperationException>(() => server.Layer.Reject());

        server.Request(Password());
        Assert.Throws<ArgumentNullException>(() => server.Layer.Accept(null!));
        Assert.Throws<ArgumentException>(() => server.Layer.AcceptPartial([]));
        Assert.Throws<ArgumentException>(() => server.Layer.AcceptPartial(["none"]));
        Assert.Throws<InvalidOperationException>(() => server.Layer.SendPrompts("", "", []));
        Assert.Empty(server.Host.Sent);
        Assert.Null(server.Host.CompletedUser);

        // A message that slips past the pause is refused, not queued behind the decision.
        Violates(() => server.Request(Password()));
    }

    [Fact]
    public void MessagesAfterSuccessAreIgnored()
    {
        Side server = Side.ReadyServer();
        server.Request(Password());
        server.Layer.Accept(TestKeys.Policy);
        Assert.Equal(52, server.Take()[0]);
        server.Host.Events.Clear();

        server.Request(Password(), user: "mallory");
        server.Request(new NoneAuthMethod());
        server.Receive(new ServiceRequestMessage("ssh-userauth"));
        server.Receive(new UserAuthInfoResponseMessage([]));
        server.Layer.Receive([50]);

        Assert.Empty(server.Host.Sent);
        Assert.Empty(server.Host.Events);
        Assert.Null(server.Host.Error);
        Assert.Equal("alice", server.Host.CompletedUser);
    }

    [Fact]
    public void TheSixthFailureDisconnectsAndTheFirstNoneIsFree()
    {
        Side server = Side.ReadyServer();
        server.Request(new NoneAuthMethod());
        server.Layer.Reject();
        server.TakeFailure();
        for (int i = 0; i < 5; i++)
        {
            server.Request(Password());
            server.Layer.Reject();
            server.TakeFailure();
            server.Host.Events.Clear();
        }

        Assert.Null(server.Host.Error);
        server.Request(new NoneAuthMethod());
        server.Layer.Reject();

        Assert.Equal(SshDisconnectReason.NoMoreAuthMethodsAvailable, server.Host.Reason);
        var error = Assert.IsType<SshAuthenticationException>(server.Host.Error);
        Assert.Equal(["password"], error.MethodsTried);
        Assert.Empty(server.Host.Sent);
        Assert.Null(server.Layer.NextDeadline);
    }

    [Fact]
    public void RefusedQueriesAndBadSignaturesCountAsAttempts()
    {
        Side server = Side.ReadyServer(limits: new SshLimits { MaxAuthenticationAttempts = 2 });
        server.Request(Query());
        server.Layer.Reject();
        server.TakeFailure();
        server.Request(new PublicKeyAuthMethod("ssh-ed25519", Query().PublicKey, Signature: new byte[] { 1 }));
        Assert.Equal(SshDisconnectReason.NoMoreAuthMethodsAvailable, server.Host.Reason);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void WhatFailuresDoNotCountIsStillBounded(int kind)
    {
        Side server = Side.ReadyServer();
        PublicKeyAuthMethod query = Query();
        int requests = 0;
        while (server.Host.Error is null && requests < 1000)
        {
            requests++;
            server.Request(kind switch { 0 => query, 1 => new KeyboardInteractiveAuthMethod(), _ => Password() });
            if (server.Host.Error is not null)
            {
                break;
            }

            switch (kind)
            {
                case 0:
                    server.Layer.AcceptPublicKey();
                    break;
                case 1:
                    server.Layer.SendPrompts("", "", [new SshPrompt("?", false)]);
                    break;
                default:
                    server.Layer.RequirePasswordChange("expired");
                    break;
            }

            server.Host.Events.Clear();
            server.Host.Sent.Clear();
        }

        Assert.Equal(65, requests);
        Assert.NotNull(server.Host.Error);
    }

    [Fact]
    public void PromptResponsesMustBeAskedForAndMatch()
    {
        Side server = Side.ReadyServer();
        Violates(() => server.Receive(new UserAuthInfoResponseMessage([])));

        server.Request(new KeyboardInteractiveAuthMethod());
        Assert.Throws<ArgumentException>(() => server.Layer.SendPrompts("", "", [new SshPrompt("", false)]));
        Assert.Throws<ArgumentException>(() => server.Layer.SendPrompts("", "", [.. Enumerable.Repeat(new SshPrompt("?", false), 65)]));
        server.Layer.SendPrompts("", "", [new SshPrompt("?", false)]);
        server.Take();
        server.Host.Events.Clear();

        // RFC 4256 3.4: the wrong number of responses fails, and the exchange is over.
        server.Receive(new UserAuthInfoResponseMessage([[1], [2]]));
        server.TakeFailure();
        Assert.Empty(server.Host.Events);
        Violates(() => server.Receive(new UserAuthInfoResponseMessage([[1]])));
    }

    [Fact]
    public void ANewRequestAbandonsPromptsWithoutAFailureMessage()
    {
        Side server = Side.ReadyServer();
        server.Request(new KeyboardInteractiveAuthMethod());
        server.Layer.SendPrompts("", "", [new SshPrompt("?", false)]);
        server.Take();
        server.Host.Events.Clear();

        server.Request(Password());
        Assert.IsType<SshPasswordAttempt>(server.Attempt());
        Assert.Empty(server.Host.Sent);
        server.Layer.Reject();
        server.TakeFailure();
        Violates(() => server.Receive(new UserAuthInfoResponseMessage([[1]])));
    }

    [Fact]
    public void OverlongPasswordsNeverReachTheApplication()
    {
        Side server = Side.ReadyServer();
        server.Request(Password(new string('x', 4097)));
        server.TakeFailure();
        Assert.Empty(server.Host.Events);
    }

    [Fact]
    public void UnknownUserWrongKeyAndWrongPasswordLookTheSame()
    {
        // The application refuses each for its own reason; the peer sees one byte sequence.
        var replies = new List<byte[]>();
        foreach ((string user, AuthMethodData method) in new (string, AuthMethodData)[]
        {
            ("nobody", Password()),
            ("alice", Password("wrong")),
            ("alice", Query()),
            ("nobody", Query()),
            ("alice", new PublicKeyAuthMethod("ssh-ed25519", Query().PublicKey, Signature: new byte[] { 1 })),
            ("alice", new UnknownAuthMethod("frobnicate", default)),
            ("alice", new PublicKeyAuthMethod("ssh-ed25519", new byte[] { 1 })),
        })
        {
            Side server = Side.ReadyServer();
            server.Request(method, user);
            if (server.Host.Events.Count > 0)
            {
                server.Layer.Reject();
            }

            replies.Add(server.Take());
        }

        Assert.All(replies, r => Assert.Equal(replies[0], r));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheDeadlineDisconnectsEvenWhileADecisionIsPending(bool pending)
    {
        var host = new FakeHost(SshRole.Server) { Now = TimeSpan.FromSeconds(5) };
        var layer = new RecursiveAI.OneSsh.Protocol.Authentication.AuthenticationLayer(host, new SshServerEngineOptions
        {
            HostKeys = [],
            AuthenticationMethods = ["password"],
            Algorithms = RecursiveAI.OneSsh.Algorithms.SshAlgorithms.Default(SshRole.Server),
        });

        // Asked for before the service may start, so that a stalled key exchange is covered.
        Assert.Equal(TimeSpan.FromSeconds(125), layer.NextDeadline);
        host.Now = TimeSpan.FromSeconds(60);
        layer.Start();
        layer.Receive(Side.Encode(new ServiceRequestMessage("ssh-userauth")));
        if (pending)
        {
            layer.Receive(Side.Encode(new UserAuthRequestMessage("alice", "ssh-connection", Password())));
        }

        host.Now = TimeSpan.FromSeconds(124.9);
        layer.Advance();
        Assert.Null(host.Error);

        host.Now = TimeSpan.FromSeconds(125);
        layer.Advance();
        Assert.IsType<SshDisconnectedException>(host.Error);
        Assert.Null(layer.NextDeadline);
        if (pending)
        {
            Assert.Throws<InvalidOperationException>(() => layer.Accept(TestKeys.Policy));
            Assert.Null(host.CompletedUser);
        }
    }

    [Fact]
    public void AnEngineNotYetStartedHasNoDeadline()
    {
        using var engine = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [],
            AuthenticationMethods = ["password"],
            Algorithms = RecursiveAI.OneSsh.Algorithms.SshAlgorithms.Default(SshRole.Server),
        });
        Assert.Null(engine.NextDeadline);
    }

    [Fact]
    public void DisposeWipesThePendingPassword()
    {
        Side server = Side.ReadyServer();
        server.Request(Password());
        var attempt = server.Attempt<SshPasswordAttempt>();
        server.Layer.Dispose();
        Assert.Equal(new byte[6], attempt.Password.ToArray());
    }

    [Fact]
    public void RandomlyDamagedMessagesOnlyRaiseProtocolErrors()
    {
        byte[][] seeds =
        [
            Side.Encode(new UserAuthRequestMessage("alice", "ssh-connection", Query())),
            Side.Encode(new UserAuthRequestMessage("alice", "ssh-connection", new PublicKeyAuthMethod("ssh-ed25519", Query().PublicKey, Signature: new byte[] { 0, 0, 0, 1, 2 }))),
            Side.Encode(new UserAuthRequestMessage("alice", "ssh-connection", Password())),
            Side.Encode(new UserAuthRequestMessage("alice", "ssh-connection", new HostBasedAuthMethod("rsa-sha2-256", Query().PublicKey, "h", "u", new byte[] { 1 }))),
            Side.Encode(new UserAuthInfoResponseMessage([[1, 2]])),
            Side.Encode(new ServiceRequestMessage("ssh-userauth")),
        ];
        var random = new Random(1);
        for (int i = 0; i < 5000; i++)
        {
            byte[] payload = (byte[])seeds[i % seeds.Length].Clone();
            for (int change = random.Next(1, 5); change > 0; change--)
            {
                payload[random.Next(payload.Length)] = (byte)random.Next(256);
            }

            if (random.Next(4) == 0)
            {
                payload = payload[..random.Next(payload.Length + 1)];
            }

            Side server = Side.ReadyServer();
            Exception? error = Record.Exception(() => server.Layer.Receive(payload));
            Assert.True(error is null or SshProtocolException, $"iteration {i}: {error}");
        }
    }
}
