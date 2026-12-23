using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>Both roles against each other: every method's success, refusal and partial success.</summary>
public class ClientServerTests
{
    private static SshPasswordCredential Password => SshCredential.Password("secret");

    private static void AcceptAll(AuthenticationLayer layer, SshAuthenticationAttempt attempt)
    {
        switch (attempt)
        {
            case SshNoneAttempt:
                layer.Reject();
                break;
            case SshPublicKeyAttempt { IsSignatureVerified: false }:
                layer.AcceptPublicKey();
                break;
            default:
                layer.Accept(TestKeys.Policy);
                break;
        }
    }

    private static void AssertSucceeded(Exchange exchange)
    {
        Assert.Null(exchange.Client.Host.Error);
        Assert.Null(exchange.Server.Host.Error);
        Assert.Equal("alice", exchange.Client.Host.CompletedUser);
        Assert.Null(exchange.Client.Host.CompletedPolicy);
        Assert.Equal("alice", exchange.Server.Host.CompletedUser);
        Assert.Same(TestKeys.Policy, exchange.Server.Host.CompletedPolicy);
        Assert.False(exchange.Client.Host.Paused);
        Assert.False(exchange.Server.Host.Paused);
        Assert.Null(exchange.Client.Layer.NextDeadline);
        Assert.Null(exchange.Server.Layer.NextDeadline);
    }

    private static SshAuthenticationException AssertRefused(Exchange exchange)
    {
        Assert.Null(exchange.Client.Host.CompletedUser);
        Assert.Null(exchange.Server.Host.CompletedUser);
        Assert.Equal(SshDisconnectReason.NoMoreAuthMethodsAvailable, exchange.Client.Host.Reason);
        return Assert.IsType<SshAuthenticationException>(exchange.Client.Host.Error);
    }

    public static TheoryData<string, string> Keys => new()
    {
        { "test_ed25519", "ssh-ed25519" },
        { "test_ecdsa256", "ecdsa-sha2-nistp256" },
        { "test_ecdsa384", "ecdsa-sha2-nistp384" },
        { "test_ecdsa521", "ecdsa-sha2-nistp521" },
        { "test_rsa", "rsa-sha2-512" },
    };

    [Theory]
    [MemberData(nameof(Keys))]
    public void PublicKeyIsProbedThenSigned(string file, string algorithm)
    {
        using var key = TestKeys.Read(file);
        var seen = new List<SshPublicKeyAttempt>();
        var exchange = new Exchange(Side.Client(null, SshCredential.Key(key)), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is SshPublicKeyAttempt offered)
                {
                    seen.Add(offered);
                }

                AcceptAll(layer, attempt);
            },
        };
        exchange.Run();

        AssertSucceeded(exchange);
        Assert.Equal([false, true], seen.Select(a => a.IsSignatureVerified));
        Assert.All(seen, a => Assert.Equal(algorithm, a.Algorithm));
        Assert.Equal(["SignatureRequired"], exchange.ClientEvents);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PublicKeyRefusedAtProbeOrAtPolicy(bool atProbe)
    {
        using var key = TestKeys.Ed25519();
        var exchange = new Exchange(Side.Client(null, SshCredential.Key(key)), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (!atProbe && attempt is SshPublicKeyAttempt { IsSignatureVerified: false })
                {
                    layer.AcceptPublicKey();
                }
                else
                {
                    layer.Reject();
                }
            },
        };
        exchange.Run();

        SshAuthenticationException error = AssertRefused(exchange);
        Assert.Equal(["publickey"], error.MethodsTried);
        Assert.Contains("publickey", error.MethodsAllowed);
    }

    [Fact]
    public void KeyAcceptedAtProbeButFailingAtSignatureNeverReachesTheApplication()
    {
        using var key = TestKeys.Ed25519();
        using var other = TestKeys.Ed25519();
        int verified = 0;
        var exchange = new Exchange(Side.Client(null, SshCredential.Key(key)), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                verified += attempt is SshPublicKeyAttempt { IsSignatureVerified: true } ? 1 : 0;
                AcceptAll(layer, attempt);
            },
            Answer = (layer, question) =>
            {
                var signature = (SignatureRequired)question;
                layer.ProvideSignature(SshCredential.Key(other).SignAsync(signature.Algorithm, signature.Data).AsTask().GetAwaiter().GetResult());
            },
        };
        exchange.Run();

        AssertRefused(exchange);
        Assert.Equal(0, verified);
    }

    [Fact]
    public void FailedOrMismatchedSignerMovesToTheNextCredential()
    {
        using var first = TestKeys.Ed25519();
        using var second = TestKeys.Ed25519();
        foreach (bool wrongAlgorithm in new[] { false, true })
        {
            var exchange = new Exchange(Side.Client(null, SshCredential.Key(first), SshCredential.Key(second), Password), Side.Server())
            {
                Decide = AcceptAll,
            };
            exchange.Answer = (layer, question) =>
            {
                if (question is SignatureRequired)
                {
                    if (wrongAlgorithm)
                    {
                        layer.ProvideSignature([0, 0, 0, 7, .. "ssh-rsa"u8, 0, 0, 0, 0]);
                    }
                    else
                    {
                        layer.SkipCredential();
                    }
                }
                else
                {
                    Exchange.Default(layer, question);
                }
            };
            exchange.Run();

            AssertSucceeded(exchange);
            Assert.Equal(["SignatureRequired", "SignatureRequired", "PasswordRequired"], exchange.ClientEvents);
        }
    }

    [Theory]
    [InlineData("rsa-sha2-512", new[] { "rsa-sha2-256", "rsa-sha2-512" })]
    [InlineData("rsa-sha2-256", new[] { "ssh-ed25519", "rsa-sha2-256" })]
    public void ServerSigAlgsChoosesTheRsaSignature(string expected, string[] advertised)
    {
        using var key = TestKeys.Read("test_rsa");
        var offered = new List<string>();
        Side client = Side.Client(null, SshCredential.Key(key));
        client.Host.ServerSignatureAlgorithms = advertised;
        new Exchange(client, Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is SshPublicKeyAttempt a)
                {
                    offered.Add(a.Algorithm);
                }

                layer.Reject();
            },
        }.Run();

        Assert.Equal([expected], offered);
    }

    [Fact]
    public void RsaWithoutServerSigAlgsTriesEachSignatureAndSha1OnlyWhenNamed()
    {
        using var key = TestKeys.Read("test_rsa");
        foreach ((SshAlgorithmPreferences preferences, string[] expected) in new (SshAlgorithmPreferences, string[])[]
        {
            (SshAlgorithms.Default(SshRole.Client), ["rsa-sha2-512", "rsa-sha2-256"]),
            (SshAlgorithms.Legacy(SshRole.Client), ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]),
        })
        {
            var offered = new List<string>();
            new Exchange(Side.Client(preferences, SshCredential.Key(key)), Side.Server(algorithms: SshAlgorithms.Legacy(SshRole.Server)))
            {
                Decide = (layer, attempt) =>
                {
                    if (attempt is SshPublicKeyAttempt a)
                    {
                        offered.Add(a.Algorithm);
                    }

                    layer.Reject();
                },
            }.Run();

            Assert.Equal(expected, offered);
        }
    }

    // What OpenSSH 7.4's sshd advertises, though it accepts rsa-sha2.
    [Fact]
    public void RsaWithServerSigAlgsNamingOnlySha1TriesEachSha2Signature()
    {
        using var key = TestKeys.Read("test_rsa");
        var offered = new List<string>();
        Side client = Side.Client(null, SshCredential.Key(key));
        client.Host.ServerSignatureAlgorithms = ["ssh-ed25519", "ssh-rsa", "ssh-dss"];
        new Exchange(client, Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is SshPublicKeyAttempt a)
                {
                    offered.Add(a.Algorithm);
                }

                layer.Reject();
            },
        }.Run();

        Assert.Equal(["rsa-sha2-512", "rsa-sha2-256"], offered);
    }

    [Fact]
    public void LegacySha1SignatureVerifiesOnlyOnAServerThatNamesIt()
    {
        using var key = TestKeys.Read("test_rsa");
        foreach (bool serverAllows in new[] { true, false })
        {
            Side client = Side.Client(SshAlgorithms.Legacy(SshRole.Client), SshCredential.Key(key));
            client.Host.ServerSignatureAlgorithms = ["ssh-rsa"];
            var exchange = new Exchange(client, Side.Server(algorithms: serverAllows ? SshAlgorithms.Legacy(SshRole.Server) : null)) { Decide = AcceptAll };
            exchange.Run();
            if (serverAllows)
            {
                AssertSucceeded(exchange);
            }
            else
            {
                AssertRefused(exchange);
            }
        }
    }

    [Fact]
    public void CertificateIsOfferedWithItsOwnAlgorithm()
    {
        using var key = TestKeys.Read("test_ed25519");
        var certificate = SshCertificate.ParseLine(File.ReadAllText(TestKeys.Fixture("test_ed25519-cert.pub")));
        SshPublicKeyAttempt? accepted = null;
        var exchange = new Exchange(Side.Client(null, SshCredential.Key(key, certificate)), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                accepted = attempt as SshPublicKeyAttempt ?? accepted;
                AcceptAll(layer, attempt);
            },
        };
        exchange.Run();

        AssertSucceeded(exchange);
        Assert.Equal("ssh-ed25519-cert-v01@openssh.com", accepted!.Algorithm);
        Assert.Equal("test-certificate", accepted.Certificate!.KeyId);
        Assert.True(accepted.IsSignatureVerified);
    }

    [Fact]
    public void HostBoundMethodIsUsedWhenAdvertisedAndChecksTheHostKey()
    {
        using var key = TestKeys.Ed25519();
        Side client = Side.Client(null, SshCredential.Key(key));
        client.Host.ServerSupportsHostBoundAuthentication = true;
        var exchange = new Exchange(client, Side.Server()) { Decide = AcceptAll };
        exchange.Run();
        AssertSucceeded(exchange);

        UserAuthRequestMessage[] requests = [.. client.Host.AllSent.Where(p => p[0] == 50).Select(p => UserAuthRequestMessage.Read(p))];
        var signed = (PublicKeyAuthMethod)requests[^1].Method;
        Assert.Equal("publickey-hostbound-v00@openssh.com", signed.MethodName);
        Assert.Equal(FakeHost.TestHostKey, signed.ServerHostKey!.Value.ToArray());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void HostBased(bool accept)
    {
        using var hostKey = TestKeys.Ed25519();
        var credential = new SshHostBasedCredential(SshCredential.Key(hostKey), "client.example.", "bob");
        SshHostBasedAttempt? seen = null;
        var exchange = new Exchange(Side.Client(null, credential), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is SshHostBasedAttempt hostBased)
                {
                    seen = hostBased;
                }

                if (accept)
                {
                    AcceptAll(layer, attempt);
                }
                else
                {
                    layer.Reject();
                }
            },
        };
        exchange.Run();

        Assert.Equal(("client.example.", "bob"), (seen!.ClientHostName, seen.ClientUserName));
        if (accept)
        {
            AssertSucceeded(exchange);
        }
        else
        {
            Assert.Equal(["hostbased"], AssertRefused(exchange).MethodsTried);
        }
    }

    [Theory]
    [InlineData("secret", true)]
    [InlineData("wrong", false)]
    public void PasswordAttemptIsWipedOnceAnswered(string password, bool succeeds)
    {
        ReadOnlyMemory<byte> held = default;
        var exchange = new Exchange(Side.Client(null, Password), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is SshPasswordAttempt p)
                {
                    held = p.Password;
                    if (p.Password.Span.SequenceEqual("secret"u8))
                    {
                        layer.Accept(TestKeys.Policy);
                        return;
                    }
                }

                layer.Reject();
            },
            Answer = (layer, _) => layer.ProvidePassword(TestKeys.Utf8(password)),
        };
        exchange.Run();

        Assert.Equal(new byte[password.Length], held.ToArray());
        if (succeeds)
        {
            AssertSucceeded(exchange);
        }
        else
        {
            AssertRefused(exchange);
        }
    }

    [Fact]
    public void PasswordChange()
    {
        var exchange = new Exchange(Side.Client(null, Password), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                switch (attempt)
                {
                    case SshPasswordAttempt { NewPassword: { } replacement } p:
                        Assert.True(p.Password.Span.SequenceEqual("secret"u8));
                        Assert.True(replacement.Span.SequenceEqual("better"u8));
                        layer.Accept(TestKeys.Policy);
                        break;
                    case SshPasswordAttempt:
                        layer.RequirePasswordChange("expired");
                        break;
                    default:
                        layer.Reject();
                        break;
                }
            },
            Answer = (layer, question) =>
            {
                if (question is PasswordChangeRequired change)
                {
                    Assert.Equal("expired", change.Prompt);
                    Assert.Throws<InvalidOperationException>(() => layer.ProvidePassword("x"u8));
                    layer.ProvideNewPassword("secret"u8, "better"u8);
                }
                else
                {
                    Exchange.Default(layer, question);
                }
            },
        };
        exchange.Run();

        AssertSucceeded(exchange);
        Assert.Equal(["PasswordRequired", "PasswordChangeRequired"], exchange.ClientEvents);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void KeyboardInteractiveOverTwoRounds(bool accept)
    {
        var credential = new SshKeyboardInteractiveCredential((_, _, _, _) => throw new InvalidOperationException());
        byte[][] answers = [TestKeys.Utf8("first"), TestKeys.Utf8("")];
        int round = 0;
        var exchange = new Exchange(Side.Client(null, credential), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is not SshKeyboardInteractiveAttempt k)
                {
                    layer.Reject();
                }
                else if (k.Responses is null)
                {
                    layer.SendPrompts("name", "instruction", [new SshPrompt("one: ", true), new SshPrompt("two: ", false)]);
                }
                else if (++round == 1)
                {
                    Assert.Equal(["first", string.Empty], k.Responses.Select(r => System.Text.Encoding.UTF8.GetString(r.Span)));
                    layer.SendPrompts(string.Empty, string.Empty, []);
                }
                else if (accept)
                {
                    Assert.Empty(k.Responses);
                    layer.Accept(TestKeys.Policy);
                }
                else
                {
                    layer.Reject();
                }
            },
            Answer = (layer, question) =>
            {
                var prompted = (KeyboardInteractivePrompted)question;
                layer.RespondToPrompts(prompted.Prompts.Count == 2 ? answers : []);
            },
        };
        exchange.Run();

        Assert.All(answers, a => Assert.All(a, b => Assert.Equal(0, b)));
        if (accept)
        {
            AssertSucceeded(exchange);
        }
        else
        {
            Assert.Equal(["keyboard-interactive"], AssertRefused(exchange).MethodsTried);
        }
    }

    [Fact]
    public void SkippingPromptsAbandonsThemForTheNextCredential()
    {
        var credential = new SshKeyboardInteractiveCredential((_, _, _, _) => throw new InvalidOperationException());
        var exchange = new Exchange(Side.Client(null, credential, Password), Side.Server())
        {
            Decide = (layer, attempt) =>
            {
                if (attempt is SshKeyboardInteractiveAttempt)
                {
                    layer.SendPrompts(string.Empty, string.Empty, [new SshPrompt("code", false)]);
                }
                else
                {
                    AcceptAll(layer, attempt);
                }
            },
            Answer = (layer, question) =>
            {
                if (question is KeyboardInteractivePrompted)
                {
                    layer.SkipCredential();
                }
                else
                {
                    Exchange.Default(layer, question);
                }
            },
        };
        exchange.Run();

        AssertSucceeded(exchange);
    }

    [Fact]
    public void NoneCanBeAccepted()
    {
        var exchange = new Exchange(Side.Client(null), Side.Server()) { Decide = (layer, _) => layer.Accept(TestKeys.Policy) };
        exchange.Run();
        AssertSucceeded(exchange);
    }

    [Fact]
    public void WithoutCredentialsTheErrorListsWhatTheServerAllows()
    {
        var exchange = new Exchange(Side.Client(null), Side.Server(["publickey", "gssapi-with-mic"]));
        exchange.Run();

        SshAuthenticationException error = AssertRefused(exchange);
        Assert.Empty(error.MethodsTried);
        Assert.Equal(["publickey", "gssapi-with-mic"], error.MethodsAllowed);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TwoFactorChainUsesEachCredentialInTurn(bool secondSucceeds)
    {
        using var key = TestKeys.Ed25519();
        // The password comes first in the list but the server only allows it after the key.
        var exchange = new Exchange(Side.Client(null, Password, SshCredential.Key(key)), Side.Server(["publickey"]))
        {
            Decide = (layer, attempt) =>
            {
                switch (attempt)
                {
                    case SshPublicKeyAttempt { IsSignatureVerified: false }:
                        layer.AcceptPublicKey();
                        break;
                    case SshPublicKeyAttempt:
                        layer.AcceptPartial(["password"]);
                        break;
                    case SshPasswordAttempt when secondSucceeds:
                        layer.Accept(TestKeys.Policy);
                        break;
                    default:
                        layer.Reject();
                        break;
                }
            },
        };
        exchange.Run();

        Assert.Equal(["SignatureRequired", "PasswordRequired"], exchange.ClientEvents);
        if (secondSucceeds)
        {
            AssertSucceeded(exchange);
        }
        else
        {
            SshAuthenticationException error = AssertRefused(exchange);
            Assert.Equal(["publickey", "password"], error.MethodsTried);
            Assert.Equal(["password"], error.MethodsAllowed);
        }
    }

    [Theory]
    [InlineData("password")]
    [InlineData("keyboard-interactive")]
    [InlineData("hostbased")]
    public void EveryMethodCanBeAPartialSuccess(string method)
    {
        using var key = TestKeys.Ed25519();
        using var hostKey = TestKeys.Ed25519();
        SshCredential first = method switch
        {
            "password" => Password,
            "hostbased" => new SshHostBasedCredential(SshCredential.Key(hostKey), "client.example.", "bob"),
            _ => new SshKeyboardInteractiveCredential((_, _, _, _) => throw new InvalidOperationException()),
        };
        var exchange = new Exchange(Side.Client(null, first, SshCredential.Key(key)), Side.Server([method]))
        {
            Decide = (layer, attempt) =>
            {
                switch (attempt)
                {
                    case SshNoneAttempt:
                        layer.Reject();
                        break;
                    case SshPublicKeyAttempt { IsSignatureVerified: false }:
                        layer.AcceptPublicKey();
                        break;
                    case SshPublicKeyAttempt:
                        layer.Accept(TestKeys.Policy);
                        break;
                    default:
                        layer.AcceptPartial(["publickey"]);
                        break;
                }
            },
        };
        exchange.Run();

        AssertSucceeded(exchange);
    }

    [Fact]
    public void BannerReachesTheClient()
    {
        string? banner = null;
        var exchange = new Exchange(Side.Client(null, Password), Side.Server(banner: "Authorised use only.")) { Decide = AcceptAll };
        exchange.Answer = (layer, question) =>
        {
            banner = (question as BannerReceived)?.Message ?? banner;
            Exchange.Default(layer, question);
        };
        exchange.Run();

        AssertSucceeded(exchange);
        Assert.Equal("Authorised use only.", banner);
    }
}
