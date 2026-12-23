using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys.Pkcs11;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Tests.Tool;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>The logins the one-line calls take from the environment and configuration: PKCS #11 tokens, host-based login and
/// <c>SSH_ASKPASS</c>; and the configuration's forwardings that fail.</summary>
/// <remarks>The token tests need SoftHSM2: <c>ONESSH_SOFTHSM</c> names its installation (with bin/softhsm2-util and the module
/// under lib/) and <c>SOFTHSM2_CONF</c>, set before the tests start, a configuration with a token directory of their own.</remarks>
public class ClientLoginTests
{
    private const string Pin = "246802";
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);
    private static readonly string? SoftHsm = System.Environment.GetEnvironmentVariable("ONESSH_SOFTHSM");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ATokenKeyLogsInAndThePinIsAskedWhenTheTokenNeedsIt(bool certificate)
    {
        using var token = TestToken.Create(certificate);
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        token.Authorize(sshd);
        Configure(sshd.Home, $"PKCS11Provider {token.Module}\n IdentityFile none\n");
        var asked = new List<string>();

        using var client = await LoadAsync(sshd, Prompts(asked, Pin));
        // A certificate shows the key without the PIN, so it waits for the server to accept the key.
        Assert.Equal(certificate ? 0 : 1, asked.Count);
        await using SshConnection connection = await SshConnection.ConnectAsync(client.Settings).WaitAsync(Patience);

        Assert.Equal([$"pin {token.Label}"], asked);
        Assert.True((await connection.RunAsync("true")).IsSuccess);
    }

    [Fact]
    public async Task AWrongPinIsAskedOnce()
    {
        using var token = TestToken.Create(certificate: true, keys: 2);
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        token.Authorize(sshd);
        Configure(sshd.Home, $"PKCS11Provider {token.Module}\n IdentityFile none\n NumberOfPasswordPrompts 0\n");
        var asked = new List<string>();

        using var client = await LoadAsync(sshd, Prompts(asked, "000000"));
        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(
            () => SshConnection.ConnectAsync(client.Settings).WaitAsync(Patience));

        Assert.Single(asked);
        Assert.Contains("was refused", failure.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(" BatchMode yes\n", "needs its PIN")]
    [InlineData(" IdentitiesOnly yes\n", null)]
    public async Task ATokenThatIsNotUsed(string lines, string? says)
    {
        using var token = TestToken.Create(certificate: false);
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        token.Authorize(sshd);
        Configure(sshd.Home, $"PKCS11Provider {token.Module}\n IdentityFile none\n{lines}");

        using var client = await LoadAsync(sshd, Prompts([], Pin));

        Assert.DoesNotContain(client.Settings.Credentials, c => c is SshPublicKeyCredential);
        if (says is not null)
        {
            Assert.Contains(says, client.CredentialNotes, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExplicitSettingsTakeATokensKeys(bool certificate)
    {
        using var token = TestToken.Create(certificate);
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        token.Authorize(sshd);

        var keys = await SshCredential.Pkcs11KeysAsync(token.Module, (_, _, _) => new(Pin.ToCharArray()));
        try
        {
            SshClientSettings settings = sshd.Settings(await sshd.ReadUserKeyAsync()) with { Credentials = [.. keys] };
            await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
            Assert.True((await connection.RunAsync("true")).IsSuccess);
        }
        finally
        {
            foreach (SshPublicKeyCredential key in keys)
            {
                (key.SigningKey as IDisposable)?.Dispose();
            }
        }

        await Assert.ThrowsAsync<Pkcs11PinException>(() => SshCredential.Pkcs11KeysAsync(token.Module));
    }

    [Fact]
    public async Task AProviderThatCannotBeLoadedIsNamedInTheError()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        Configure(sshd.Home, "PKCS11Provider /nowhere/token.so\n IdentityFile none\n");

        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(
            () => Ssh.ConnectAsync($"ssh://127.0.0.1:{sshd.Port}", Environment(sshd.Home), null, default).WaitAsync(Patience));

        Assert.Contains("/nowhere/token.so", failure.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("force", "", false, true)]
    [InlineData("FORCE", "", true, true)]
    [InlineData("never", ":0", false, false)]
    [InlineData("", "", false, false)]
    [InlineData("", ":0", false, true)]
    [InlineData("", ":0", true, false)]
    [InlineData("prefer", "", false, false)]
    [InlineData("prefer", ":0", true, true)]
    public void AskPassIsUsedWhenSshWouldUseIt(string require, string display, bool terminal, bool used)
    {
        var variables = new Dictionary<string, string?>
        {
            ["SSH_ASKPASS"] = "/bin/false",
            ["SSH_ASKPASS_REQUIRE"] = require,
            ["DISPLAY"] = display,
        };

        Assert.Equal(used, AskPass.Prompts(n => variables.GetValueOrDefault(n), () => terminal, null) is not null);
        Assert.Null(AskPass.Prompts(n => n == "SSH_ASKPASS" ? null : variables.GetValueOrDefault(n), () => terminal, null));
    }

    [Fact]
    public async Task AskPassOpensAnEncryptedKeyFile()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string key = Path.Combine(sshd.Directory, "locked");
        SshdFixture.KeyGen(["-t", "ed25519", "-N", "open sesame", "-f", key]);
        sshd.Authorize(key + ".pub");
        Configure(sshd.Home, $"IdentityFile {key}\n IdentitiesOnly yes\n");
        string program = Script(sshd.Directory, "echo \"$1\" >> asked; echo 'open sesame'");

        SshResult result = await RunAsync(sshd, program);

        Assert.True(result.IsSuccess);
        Assert.Equal($"Enter passphrase for key '{key}': \n", File.ReadAllText(Path.Combine(sshd.Directory, "asked")));
        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(() => RunAsync(sshd, null));
        Assert.Contains("SSH_ASKPASS", failure.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("echo 'ssh secret'", true)]
    [InlineData("exit 1", false)]
    public async Task AskPassAnswersForAPassword(string body, bool accepted)
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        Directory.CreateDirectory(rig.PathOf(".ssh"));
        rig.Secret(".ssh/config", "StrictHostKeyChecking accept-new\n");
        string program = Script(rig.Directory, "echo \"$1\" >> asked; " + body.Replace("ssh secret", ToolRig.Password, StringComparison.Ordinal));
        Task<SshConnection> connecting = Ssh.ConnectAsync(
            $"ssh://tester@127.0.0.1:{rig.Port}", Environment(rig.Directory, program), null, default).WaitAsync(Patience);

        if (accepted)
        {
            await (await connecting).DisposeAsync();
        }
        else
        {
            await Assert.ThrowsAsync<SshAuthenticationException>(() => connecting);
        }

        // A program that gives up is not asked the same thing again.
        Assert.Single(File.ReadAllLines(rig.PathOf("asked")), l => l.EndsWith("password: ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheOneLineCallsNeverAskAboutAnUnknownHostKey()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        File.Delete(sshd.KnownHosts);
        Configure(sshd.Home, "IdentityFile ~/.ssh/id_ed25519\n");
        string program = Script(sshd.Directory, "echo yes");

        await Assert.ThrowsAsync<SshHostKeyUnknownException>(() => RunAsync(sshd, program));
        Assert.False(File.Exists(sshd.KnownHosts));
    }

    [Theory]
    [InlineData("echo yes", true)]
    [InlineData("echo YES", true)]
    [InlineData("echo 'yes please'", false)]
    [InlineData("echo hunter2", false)]
    [InlineData("echo", false)]
    [InlineData("echo yes; exit 1", false)]
    public async Task OnlyYesFromAskPassAcceptsAHostKey(string body, bool accepted)
    {
        string directory = Directory.CreateTempSubdirectory("onessh-ask-").FullName;
        try
        {
            string program = Script(directory, body);
            SshPrompts prompts = AskPass.Prompts(n => n == "SSH_ASKPASS" ? program : n == "SSH_ASKPASS_REQUIRE" ? "force" : null, () => false, null)!;
            using var key = OneCrypto.Primitives.Ed25519PrivateKey.Generate();
            SshPublicKey host = SshPublicKey.FromPublicKeyInfo(OneCrypto.Keys.PrivateKey.FromEd25519(key).PublicKey);

            Assert.Equal(accepted, await prompts.ConfirmHostKey(new SshHostKeyContext("host", 22, host, null), default));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData("", 0x180, true)]
    [InlineData(" HostbasedAcceptedAlgorithms rsa-sha2-256\n", 0x180, false)]
    [InlineData("", 0, false)]
    public async Task HostBasedLoginUsesAHostKeyThatCanBeRead(string lines, int mode, bool accepted)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The key is made unreadable by its Unix mode.");
        Assert.SkipWhen(SshdFixture.OpenSsh is null, "ssh-keygen makes the key: set ONESSH_OPENSSH.");
        string directory = Directory.CreateTempSubdirectory("onessh-hostbased-").FullName;
        try
        {
            string hostKey = Path.Combine(directory, "ssh_host_ed25519_key");
            SshdFixture.KeyGen(["-t", "ed25519", "-N", "", "-f", hostKey]);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(hostKey, (UnixFileMode)mode);
            }
            Directory.CreateDirectory(Path.Combine(directory, ".ssh"));
            Write(Path.Combine(directory, ".ssh", "config"),
                $"StrictHostKeyChecking accept-new\nHostbasedAuthentication yes\n{lines}");
            SshHostBasedAttempt? seen = null;
            using var serverKey = OneCrypto.Primitives.Ed25519PrivateKey.Generate();
            await using var listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
            {
                HostKeys = [new SshHostKey(OneCrypto.Keys.PrivateKey.FromEd25519(serverKey))],
                Authenticator = new HostBasedOnly(attempt => seen = attempt),
                Policy = new SshSessionPolicy { AllowExec = true },
            });
            var environment = new SshEnvironment(
                n => n switch { "HOME" => directory, "USER" => "tester", _ => null }, systemDirectory: directory);
            Task<SshConnection> connecting = Ssh.ConnectAsync(
                $"ssh://127.0.0.1:{listener.LocalEndPoint.Port}", environment, null, default).WaitAsync(Patience);

            if (accepted)
            {
                await (await connecting).DisposeAsync();
                Assert.EndsWith(".", seen!.ClientHostName, StringComparison.Ordinal);
                Assert.Equal("tester", seen.ClientUserName);
            }
            else
            {
                SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(() => connecting);
                Assert.Contains("HostbasedAuthentication was passed over", failure.Message, StringComparison.Ordinal);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task ForwardingsThatFailAreListed()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        using var taken = new TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        int port = ((IPEndPoint)taken.LocalEndpoint).Port;
        Configure(sshd.Home, $"IdentityFile ~/.ssh/id_ed25519\n LocalForward 127.0.0.1:{port} localhost:1\n");

        await using SshConnection connection = await Ssh.ConnectAsync($"ssh://127.0.0.1:{sshd.Port}", Environment(sshd.Home), null, default)
            .WaitAsync(Patience);
        await using SshForward forward = await Ssh.ForwardAsync($"ssh://127.0.0.1:{sshd.Port}", Environment(sshd.Home),
            c => c.ForwardDynamicAsync(new IPEndPoint(IPAddress.Loopback, 0)), default).WaitAsync(Patience);

        SshForwardingFailure failure = Assert.Single(connection.FailedForwardings);
        Assert.Equal(("localforward", $"127.0.0.1:{port}"), (failure.Keyword, failure.Listen));
        Assert.Single(forward.FailedForwardings);
    }

    private sealed class HostBasedOnly(Action<SshHostBasedAttempt> accepted) : ISshAuthenticator
    {
        public System.Collections.Immutable.ImmutableArray<string> Methods => ["hostbased"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            if (attempt is not SshHostBasedAttempt hostBased)
            {
                return new(SshAuthenticationResult.Reject);
            }

            accepted(hostBased);
            return new(SshAuthenticationResult.Accept(new SshPrincipal("tester")));
        }
    }

    private static void Configure(string home, string lines) => Write(Path.Combine(home, ".ssh", "config"), "Host *\n " + lines);

    // ssh refuses a configuration that others can write, whatever the umask of the tests.
    private static void Write(string path, string text)
    {
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static SshEnvironment Environment(string home, string? askPass = null) => new(
        name => name switch
        {
            "HOME" => home,
            "USER" => System.Environment.UserName,
            "SSH_ASKPASS" => askPass,
            "SSH_ASKPASS_REQUIRE" => "force",
            _ => null,
        },
        systemDirectory: Path.Combine(home, "etc"))
    { UsesAskPass = true, Terminal = static () => false };

    private static async Task<SshResult> RunAsync(SshdFixture sshd, string? askPass)
    {
        await using SshConnection connection = await Ssh.ConnectAsync(
            $"ssh://127.0.0.1:{sshd.Port}", Environment(sshd.Home, askPass), null, default).WaitAsync(Patience);
        return await connection.RunAsync("true").WaitAsync(Patience);
    }

    private static string Script(string directory, string body)
    {
        string path = Path.Combine(directory, "askpass");
        File.WriteAllText(path, $"#!/bin/sh\ncd '{directory}'\n{body}\n");
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The askpass program here is a shell script.");
        }
        else
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return path;
    }

    private static Task<SshConfiguredClient> LoadAsync(SshdFixture sshd, SshPrompts prompts) => SshConfiguredClient.LoadAsync(
        new SshConfiguredRequest { Destination = $"ssh://127.0.0.1:{sshd.Port}", Prompts = prompts }, Environment(sshd.Home), default);

    private static SshPrompts Prompts(List<string> asked, string pin) => new()
    {
        ConfirmHostKey = (_, _) => new(false),
        Passphrase = (_, _) => new((char[]?)null),
        Password = (_, _, _) => new(Array.Empty<byte>()),
        KeyboardInteractive = (_, _, _, _, _, _) => new(Array.Empty<byte[]>()),
        Pin = (token, _, _) =>
        {
            asked.Add($"pin {token}");
            return new(pin.ToCharArray());
        },
    };

    // A token of its own with P-256 keys made on it, with or without certificates for them.
    private sealed class TestToken : IDisposable
    {
        private readonly List<SshPublicKey> _keys = [];

        public string Label { get; } = "onessh-" + Guid.NewGuid().ToString("N")[..12];

        public string Module { get; private set; } = "";

        public static TestToken Create(bool certificate, int keys = 1)
        {
            Assert.SkipWhen(SoftHsm is null || System.Environment.GetEnvironmentVariable("SOFTHSM2_CONF") is null,
                "ONESSH_SOFTHSM and SOFTHSM2_CONF are not set.");
            var token = new TestToken
            {
                Module = Directory.GetFiles(Path.Combine(SoftHsm!, "lib"), "libsofthsm2.so", SearchOption.AllDirectories)[0],
            };
            token.Util("--init-token", "--free", "--label", token.Label, "--so-pin", "13579135", "--pin", Pin);
            using var module = Pkcs11Module.Load(token.Module);
            using Pkcs11Session session = module.GetSlots().Single(s => s.GetTokenInfo().Label == token.Label).OpenSession(readWrite: true);
            session.Login(Pin);
            using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            for (byte i = 1; i <= keys; i++)
            {
                Pkcs11Key made = session.GenerateKeyPair(Pkcs11KeyPairSpec.P256(), $"key{i}", [i]);
                token._keys.Add(SshPublicKey.FromPublicKeyInfo(made.PublicKey));
                if (certificate)
                {
                    using var subject = ECDsa.Create();
                    subject.ImportSubjectPublicKeyInfo(made.PublicKey.Encoded.Span, out _);
                    var request = new CertificateRequest($"CN=key{i}", subject, HashAlgorithmName.SHA256);
                    using X509Certificate2 signed = request.Create(new X500DistinguishedName("CN=test authority"),
                        X509SignatureGenerator.CreateForECDsa(authority), DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [i]);
                    session.ImportCertificate(OneCrypto.Certificate.Parse(signed.RawData), $"key{i}", [i]);
                }
            }

            // The tests start logged out, as a new process would.
            session.Logout();
            return token;
        }

        public void Authorize(SshdFixture sshd)
        {
            string file = Path.Combine(sshd.Directory, "token.pub");
            File.WriteAllText(file, string.Concat(_keys.Select(k => k.ToAuthorizedKey() + "\n")));
            sshd.Authorize(file);
        }

        public void Dispose() => Util("--delete-token", "--token", Label);

        private void Util(params string[] arguments)
        {
            using Process util = Process.Start(new ProcessStartInfo(Path.Combine(SoftHsm!, "bin", "softhsm2-util"), ["--module", Module, .. arguments])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            string output = util.StandardOutput.ReadToEnd() + util.StandardError.ReadToEnd();
            util.WaitForExit();
            Assert.True(util.ExitCode == 0, output);
        }
    }
}
