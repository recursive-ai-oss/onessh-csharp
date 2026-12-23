using System.Collections.Immutable;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>User certificates made by <c>ssh-keygen</c>, from files and from <c>ssh-agent</c>, against an <c>sshd</c> that trusts
/// only their authority unless a test says otherwise.</summary>
public sealed class ClientCertificateTests : IAsyncLifetime
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private readonly string _keys = Directory.CreateTempSubdirectory("onessh-cert-").FullName;

    private string Authority => Path.Combine(_keys, "ca");

    public ValueTask InitializeAsync() => default;

    public ValueTask DisposeAsync()
    {
        Directory.Delete(_keys, recursive: true);
        return default;
    }

    private async Task<SshdFixture> StartAsync(bool authorizedKeys = false, string extra = "")
    {
        if (Environment.GetEnvironmentVariable("ONESSH_OPENSSH") is null)
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        SshdFixture.KeyGen("-t", "ed25519", "-N", "", "-C", "test authority", "-f", Authority);
        return await SshdFixture.StartAsync(
            $"TrustedUserCAKeys {Authority}.pub\n{(authorizedKeys ? "" : "AuthorizedKeysFile none\n")}{extra}");
    }

    private string NewKey(string name, string type = "ed25519")
    {
        string path = Path.Combine(_keys, name);
        SshdFixture.KeyGen("-t", type, "-N", "", "-C", name, "-f", path);
        return path;
    }

    // Writes <key>-cert.pub and returns its path.
    private string Certify(string key, params string[] options)
    {
        SshdFixture.KeyGen(["-s", Authority, "-I", "test", "-n", Environment.UserName, .. options, key + ".pub"]);
        return key + "-cert.pub";
    }

    private static SshEnvironment Home(SshdFixture sshd, TestAgent? agent)
    {
        var variables = new Dictionary<string, string?>
        {
            ["HOME"] = sshd.Home, ["USER"] = Environment.UserName, ["SSH_AUTH_SOCK"] = agent?.Socket,
        };
        return new SshEnvironment(name => variables.GetValueOrDefault(name), () => [], Path.Combine(sshd.Home, "etc"));
    }

    private static void Configure(SshdFixture sshd, string lines)
    {
        string path = Path.Combine(sshd.Home, ".ssh", "config");
        File.WriteAllText(path, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n{lines}");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static async Task LogInAsync(SshEnvironment environment)
    {
        await using SshConnection connection = await Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience);
    }

    // "ED25519-CERT" or "ED25519" for each key sshd accepted, in order.
    private static List<string> Accepted(SshdFixture sshd) =>
        [.. sshd.Log.Split('\n')
            .Where(l => l.Contains(" publickey for ", StringComparison.Ordinal) && !l.Contains("Failed", StringComparison.Ordinal))
            .Select(l => l[(l.IndexOf("ssh2: ", StringComparison.Ordinal) + 6)..].Split(' ')[0])];

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa")]
    [InlineData("rsa")]
    public async Task TheCertificateBesideAnIdentityFileLogsIn(string type)
    {
        await using SshdFixture sshd = await StartAsync();
        string key = NewKey("id", type);
        Certify(key);
        Configure(sshd, $" IdentityFile {key}\n");

        await LogInAsync(Home(sshd, null));

        Assert.Equal([$"{type.ToUpperInvariant()}-CERT"], Accepted(sshd));
    }

    [Theory]
    [InlineData("ed25519")]
    [InlineData("rsa")]
    public async Task ACertificateTheAgentHoldsLogsIn(string type)
    {
        await using SshdFixture sshd = await StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        string key = NewKey("id", type);
        Certify(key);
        agent.Add(key);
        File.Delete(key);
        File.Delete(key + ".pub");
        File.Delete(key + "-cert.pub");
        Configure(sshd, string.Empty);

        await LogInAsync(Home(sshd, agent));

        Assert.Equal([$"{type.ToUpperInvariant()}-CERT"], Accepted(sshd));

        // The low level offers certificates first, and takes one for a single key.
        var client = new SshAgentClient(new SshAgentOptions { SocketPath = agent.Socket });
        ImmutableArray<SshPublicKeyCredential> all = await SshCredential.AgentKeysAsync(client);
        Assert.Equal([true, false], all.Select(c => c.Certificate is not null));
        var settings = new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = sshd.Port,
            UserName = Environment.UserName,
            Credentials = [SshCredential.AgentKey(client, all[0].PublicKey, all[0].Certificate)],
            HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(sshd.KnownHosts),
        };
        await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
    }

    [Fact]
    public async Task ACertificateFileIsSignedByTheAgentUnlessIdentitiesOnlyLeavesTheKeyOut()
    {
        await using SshdFixture sshd = await StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        string key = NewKey("id");
        agent.Add(key);
        string certificate = Certify(key);
        File.Delete(key);
        Configure(sshd, $" CertificateFile {certificate}\n");

        await LogInAsync(Home(sshd, agent));

        Assert.Equal(["ED25519-CERT"], Accepted(sshd));
        Configure(sshd, $" CertificateFile {certificate}\n IdentitiesOnly yes\n");
        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(() => LogInAsync(Home(sshd, agent)));
        Assert.Contains("no private key", failure.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CertificateFilesComeFirstAndReplaceTheOneBesideTheKey()
    {
        // Two are required, so the order shows in the log.
        await using SshdFixture sshd = await StartAsync(authorizedKeys: true, "AuthenticationMethods publickey,publickey");
        string key = NewKey("id");
        Certify(key);
        string elsewhere = Path.Combine(_keys, "other-cert.pub");
        File.Move(key + "-cert.pub", elsewhere);
        Certify(key, "-z", "7");
        // sshd does not take one key twice, so the plain key accepted afterwards is another.
        string second = NewKey("second");
        sshd.Authorize(second + ".pub");
        Configure(sshd, $" IdentityFile {key}\n IdentityFile {second}\n CertificateFile {elsewhere}\n");

        await LogInAsync(Home(sshd, null));

        Assert.Equal(["ED25519-CERT", "ED25519"], Accepted(sshd));
        Assert.DoesNotContain("serial 7", sshd.Log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnExpiredCertificateAndAHostCertificateAreNamedInTheError()
    {
        await using SshdFixture sshd = await StartAsync();
        string key = NewKey("id");
        string expired = Certify(key, "-V", "-2d:-1d");
        string host = NewKey("host");
        SshdFixture.KeyGen("-s", Authority, "-I", "host", "-h", host + ".pub");
        Configure(sshd, $" IdentityFile {key}\n CertificateFile {expired}\n CertificateFile {host}-cert.pub\n");

        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(() => LogInAsync(Home(sshd, null)));

        Assert.Contains("expired", failure.Message, StringComparison.Ordinal);
        Assert.Contains("host-cert.pub", failure.Message, StringComparison.Ordinal);
    }
}
