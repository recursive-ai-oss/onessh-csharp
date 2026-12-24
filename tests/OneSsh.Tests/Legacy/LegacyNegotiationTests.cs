using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using OneSsh.Tests;
using OneSsh.Tests.Server;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Transport;
using RecursiveAI.OneSsh.Tests.Tool;

namespace RecursiveAI.OneSsh.Tests.Legacy;

/// <summary>Peers that offer only old algorithms: the error names what to add, and adding it connects.</summary>
public partial class LegacyNegotiationTests
{
    private const string Gcm = "aes128-gcm@openssh.com";

    [Fact]
    public void EverythingMissingIsNamedAtOnce()
    {
        SshAlgorithmPreferences old = SshAlgorithms.Default(SshRole.Server) with
        {
            HostKey = ["ssh-rsa"],
            Ciphers = ["3des-cbc", "aes128-cbc"],
            Macs = ["hmac-md5", "hmac-sha1"],
        };
        TestHostKey key = TestHostKey.Rsa();
        (TestPeer refused, _) = Pair(SshAlgorithms.Default(SshRole.Client), old, key);
        SshNegotiationException error = Assert.IsType<SshNegotiationException>(refused.Error);

        // Of two names the peer offers, the one this library prefers, whatever order the peer put them in.
        const string Add = "Algorithms = SshAlgorithms.Default(SshRole.Client).Add(\"ssh-rsa\", \"aes128-cbc\", \"hmac-sha1\")";
        Assert.Contains(Add, error.Message, StringComparison.Ordinal);
        Assert.Contains("\"HostKeyAlgorithms +ssh-rsa\" and \"Ciphers +aes128-cbc\" and \"MACs +hmac-sha1\" in ssh_config", error.Message,
            StringComparison.Ordinal);

        (TestPeer connected, TestPeer server) = Pair(SshAlgorithms.Default(SshRole.Client).Add("ssh-rsa", "aes128-cbc", "hmac-sha1"), old, key);
        Assert.Null(connected.Error);
        Assert.Null(server.Error);
    }

    // An old client at our server: it is told nothing it can act on, so the audit trail has to say what to change.
    [Fact]
    public async Task OurServersAuditNamesTheOptInForAnOldClient()
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        CancellationToken token = deadline.Token;
        using ISigningKey rsa = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        using ISigningKey userKey = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        var audit = new Recorder();
        string authorized = "ssh-rsa " + Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(userKey.PublicKey).Blob.Span);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(rsa)],
            Authenticator = SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(authorized)),
            Audit = audit,
        };
        SshAlgorithmPreferences old = SshAlgorithms.Default(SshRole.Client) with
        {
            HostKey = ["ssh-rsa"],
            PublicKey = ["ssh-rsa"],
            Ciphers = ["aes128-cbc"],
            Macs = ["hmac-sha1"],
        };

        async Task ConnectAsync(SshServerSettings server, Func<Task>? afterwards = null)
        {
            await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), server, token);
            try
            {
                await using SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
                {
                    Host = "127.0.0.1",
                    Port = listener.LocalEndPoint.Port,
                    UserName = "alice",
                    Credentials = [SshCredential.Key(userKey)],
                    HostKeyVerifier = SshHostKeyVerifiers.PublicKey(server.HostKeys[0].PublicKey),
                    Algorithms = old,
                }, token);
            }
            finally
            {
                // The client can fail before the server has read what it sent, and stopping the listener would end that.
                await (afterwards?.Invoke() ?? Task.CompletedTask);
            }
        }

        async Task Audited()
        {
            while (!audit.Events.OfType<SshRefusalAudit>().Any())
            {
                await Task.Delay(20, token);
            }
        }

        await Assert.ThrowsAnyAsync<SshException>(() => ConnectAsync(settings, Audited));
        const string instruction = "set Algorithms = SshAlgorithms.Default(SshRole.Server).Add(\"ssh-rsa\", \"aes128-cbc\", \"hmac-sha1\") in SshServerSettings";
        Assert.Contains(audit.Events.OfType<SshRefusalAudit>(), r => r.Reason.Contains(instruction, StringComparison.Ordinal));
        await ConnectAsync(settings with { Algorithms = SshAlgorithms.Default(SshRole.Server).Add("ssh-rsa", "aes128-cbc", "hmac-sha1") });
    }

    [Theory]
    [InlineData(SshAlgorithmCategory.HostKey, "ssh-rsa")]
    [InlineData(SshAlgorithmCategory.Cipher, "3des-cbc")]
    [InlineData(SshAlgorithmCategory.Cipher, "aes192-cbc")]
    [InlineData(SshAlgorithmCategory.Mac, "hmac-md5")]
    [InlineData(SshAlgorithmCategory.Mac, "hmac-sha1-96-etm@openssh.com")]
    [InlineData(SshAlgorithmCategory.KeyExchange, "diffie-hellman-group1-sha1")]
    [InlineData(SshAlgorithmCategory.KeyExchange, "diffie-hellman-group-exchange-sha1")]
    public void APeerWithOnlyALegacyAlgorithmConnectsOnceTheNamedOneIsAdded(SshAlgorithmCategory category, string legacy)
    {
        SshAlgorithmPreferences Only(SshAlgorithmPreferences set) => category switch
        {
            SshAlgorithmCategory.KeyExchange => set with { KeyExchange = [legacy] },
            SshAlgorithmCategory.HostKey => set with { HostKey = [legacy] },
            SshAlgorithmCategory.Cipher => set with { Ciphers = [legacy], Macs = ["hmac-sha2-256"] },
            _ => set with { Ciphers = ["aes128-cbc"], Macs = [legacy] },
        };

        // The MAC cases need a cipher that takes a MAC, which the published build has only in CBC.
        SshAlgorithmPreferences client = SshAlgorithms.Default(SshRole.Client);
        if (category == SshAlgorithmCategory.Mac)
        {
            client = client with { Ciphers = ["aes128-cbc"] };
        }

        TestHostKey key = legacy == "ssh-rsa" ? TestHostKey.Rsa() : TestHostKey.Ed25519Key();
        (TestPeer refused, TestPeer server) = Pair(client, Only(SshAlgorithms.Legacy(SshRole.Server)), key);
        SshNegotiationException error = Assert.IsType<SshNegotiationException>(refused.Error);
        Assert.Equal((category, legacy), (error.Category, error.OptIn));
        Assert.Contains($" +{legacy}\" in ssh_config", error.Message, StringComparison.Ordinal);
        Assert.Contains("weak and off by default", error.Message, StringComparison.Ordinal);
        // Settings that were changed are added to; telling their owner to start from the default would undo the change.
        string from = category == SshAlgorithmCategory.Mac ? "settings.Algorithms" : "SshAlgorithms.Default(SshRole.Client)";
        Assert.Contains($"Algorithms = {from}.Add(\"{legacy}\") in SshClientSettings", error.Message, StringComparison.Ordinal);
        SshNegotiationException theirs = Assert.IsType<SshNegotiationException>(server.Error);
        Assert.Contains($"Algorithms = settings.Algorithms.Add(\"{theirs.OptIn}\") in SshServerSettings", theirs.Message, StringComparison.Ordinal);

        SshAlgorithmPreferences added = client.Add(error.OptIn!);
        (TestPeer connected, server) = Pair(added, Only(SshAlgorithms.Legacy(SshRole.Server)), key);
        Assert.Null(connected.Error);
        Assert.True(connected.AuthenticationStarted && server.AuthenticationStarted);
    }

    [Theory]
    [InlineData("hmac-sha1")]
    [InlineData("hmac-md5-96")]
    public void ThreeDesCarriesDataBothWaysWithEitherMacOrder(string mac)
    {
        foreach (string name in (string[])[mac, mac + "-etm@openssh.com"])
        {
            SshAlgorithmPreferences set = SshAlgorithms.Legacy(SshRole.Client) with { Ciphers = ["3des-cbc"], Macs = [name] };
            (TestPeer client, TestPeer server) = Pair(set, SshAlgorithms.Legacy(SshRole.Server) with { Ciphers = ["3des-cbc"], Macs = [name] });
            for (int size = 1; size <= 9000; size += 1499)
            {
                byte[] message = new IgnoreMessage(new byte[size]).ToPayload();
                client.SendPayload(message);
                server.SendPayload(message);
                Wire.Pump(client, server);
            }

            Assert.Null(client.Error);
            Assert.Null(server.Error);
        }
    }

    [Fact]
    public void TheSuggestionIsNeverOneTheTerrapinProtectionWouldDropAgain()
    {
        SshAlgorithmPreferences old = SshAlgorithms.Legacy(SshRole.Server) with
        {
            Ciphers = ["aes128-cbc"],
            Macs = ["hmac-sha1-etm@openssh.com", "hmac-sha1"],
        };
        SshAlgorithmPreferences client = SshAlgorithms.Default(SshRole.Client) with { Ciphers = ["aes128-cbc"] };
        TestPeer peer = TestPeer.Client(o => o with { Algorithms = client, SoftwareVersion = "Old" });
        TestPeer server = TestPeer.Server(o => o with { Algorithms = old, SoftwareVersion = "Old", OfferStrictKeyExchange = false });
        peer.Start();
        server.Start();
        server.Receive(peer.TakeOutput());
        peer.Receive(server.TakeOutput());
        server.Advance(TimeSpan.FromSeconds(3));
        Wire.Pump(peer, server);
        Assert.Equal("hmac-sha1", Assert.IsType<SshNegotiationException>(peer.Error).OptIn);
    }

    [Theory]
    [InlineData(SshRole.Client)]
    [InlineData(SshRole.Server)]
    public void ChaChaIsLeftOutForAPeerWithoutStrictKeyExchange(SshRole role)
    {
        SshAlgorithmPreferences safe = Negotiation.TerrapinSafe(SshAlgorithms.Default(role), peer: null, role);
        Assert.DoesNotContain("chacha20-poly1305@openssh.com", safe.Ciphers);
        Assert.Contains(Gcm, safe.Ciphers);
    }

    // ssh_config and the tool's -o take the line and the option the message gives, one failure after another.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheMessageCanBeFollowedInSshConfigAndOnTheCommandLine(bool file)
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        using RSA rsa = RSA.Create(2048);
        using ISigningKey hostKey = PrivateKey.FromRsa(rsa, ownsKey: false);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = SshAuthenticators.AuthorizedKeys(rig.PathOf("authorized_keys")),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = static (_, _) => Task.FromResult(7),
            Algorithms = SshAlgorithms.Legacy(SshRole.Server) with
            {
                HostKey = ["ssh-rsa"],
                Ciphers = ["3des-cbc"],
                Macs = ["hmac-md5"],
            },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);
        string port = listener.LocalEndPoint.Port.ToString(CultureInfo.InvariantCulture);
        rig.Secret("known_hosts", $"[127.0.0.1]:{port} {SshPublicKey.FromPublicKeyInfo(hostKey.PublicKey).ToAuthorizedKey()}\n");
        var given = new List<string>();
        (int Status, string Output, string Error) run = default;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            rig.Secret("config", string.Join('\n', file ? given : []) + "\n");
            run = await rig.RunAsync(
            [
                "-F", rig.PathOf("config"), "-i", rig.PathOf(".ssh/id_ed25519"), "-oUserKnownHostsFile=" + rig.PathOf("known_hosts"),
                "-oGlobalKnownHostsFile=none", .. file ? [] : given.Select(static o => "-o" + o), "-p", port, "tester@127.0.0.1", "x",
            ]);
            Match advice = (file ? ConfigLine() : Option()).Match(run.Error);
            if (!advice.Success)
            {
                break;
            }

            given.AddRange(file
                ? advice.Groups[1].Value.Split("\" and \"")
                : advice.Groups[1].Value.Split(" -o "));
        }

        Assert.True(run.Status == 7, run.Error);
        Assert.Equal(3, given.Count);
    }

    [GeneratedRegex("write \"(.+?)\" in ssh_config")]
    private static partial Regex ConfigLine();

    [GeneratedRegex("give onessh -o (.+?)\\.(?:\\s|$)")]
    private static partial Regex Option();

    private static (TestPeer Client, TestPeer Server) Pair(SshAlgorithmPreferences client, SshAlgorithmPreferences server, TestHostKey? key = null)
    {
        TestPeer one = TestPeer.Client(o => o with { Algorithms = client });
        TestPeer other = TestPeer.Server(o => o with { Algorithms = server }, key);
        Wire.Connect(one, other);
        return (one, other);
    }
}
