using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using OneSsh.Tests;
using OneSsh.Tests.Server;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Tests.Legacy;

/// <summary>Old algorithms and the FIPS set against a local OpenSSH, through the public API, both ways. Skipped unless
/// ONESSH_OPENSSH names an installation.</summary>
public class LegacyOpenSshTests
{
#if ONECRYPTO_FFDH
    private const string OldKex = "diffie-hellman-group1-sha1";
#else
    private const string OldKex = "ecdh-sha2-nistp256";
#endif

    [Theory]
    [InlineData("3des-cbc", "hmac-md5")]
    [InlineData("aes256-cbc", "hmac-sha1-96")]
    public async Task AnOldSshdIsReachedByAddingWhatEachErrorNames(string cipher, string mac)
    {
        using var keys = new Scratch();
        keys.KeyGen("rsa", "host");
        keys.KeyGen("rsa", "user");
        await using SshdFixture sshd = await SshdFixture.StartAsync(
            $"LogLevel DEBUG1\nHostKey {keys.PathOf("host")}\nHostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ssh-rsa\nKexAlgorithms {OldKex}\n"
            + $"Ciphers {cipher}\nMACs {mac}");
        sshd.Authorize(keys.PathOf("user.pub"));
        File.AppendAllText(sshd.KnownHosts, $"[127.0.0.1]:{sshd.Port} {File.ReadAllText(keys.PathOf("host.pub"))}");
        using ISigningKey user = keys.Read("user");

        SshAlgorithmPreferences algorithms = SshAlgorithms.Default(SshRole.Client);
        algorithms = algorithms with { PublicKey = algorithms.PublicKey.Add("ssh-rsa") };
        var added = new List<string>();
        SshConnection? connection = null;
        for (int attempt = 0; connection is null && attempt < 6; attempt++)
        {
            try
            {
                connection = await SshConnection.ConnectAsync(sshd.Settings(user) with { Algorithms = algorithms }).WaitAsync(Servers.Patience);
            }
            catch (SshNegotiationException error)
            {
                string name = error.OptIn ?? throw new InvalidOperationException(error.Message);
                added.Add(name);
                algorithms = error.Category switch
                {
                    SshAlgorithmCategory.KeyExchange => algorithms with { KeyExchange = algorithms.KeyExchange.Add(name) },
                    SshAlgorithmCategory.HostKey => algorithms with { HostKey = algorithms.HostKey.Add(name) },
                    SshAlgorithmCategory.Cipher => algorithms with { Ciphers = algorithms.Ciphers.Add(name) },
                    _ => algorithms with { Macs = algorithms.Macs.Add(name) },
                };
            }
        }

        await using SshConnection open = connection ?? throw new InvalidOperationException(sshd.Log);
        SshResult result = await open.RunAsync("echo old").WaitAsync(Servers.Patience);
        Assert.Equal("old\n", result.StandardOutput);
        Assert.Contains("ssh-rsa", added);
        Assert.Contains(cipher, added);
        Assert.Contains(mac, added);
        Assert.Contains("kex: host key algorithm: ssh-rsa", sshd.Log, StringComparison.Ordinal);
        Assert.Contains($"kex: algorithm: {OldKex}", sshd.Log, StringComparison.Ordinal);
        Assert.Contains($"cipher: {cipher} MAC: {mac}", sshd.Log, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("3des-cbc", "hmac-md5-etm@openssh.com")]
    [InlineData("aes192-cbc", "hmac-sha1")]
    public async Task SshReachesAServerThatNamesTheOldAlgorithmsAndNoOtherServer(string cipher, string mac)
    {
        using var rig = new SshRig();
        using var keys = new Scratch();
        keys.KeyGen("rsa", "host");
        using ISigningKey hostKey = keys.Read("host");
        string[] host = File.ReadAllText(keys.PathOf("host.pub")).Split(' ');

        // The user's key is an RSA one, signing with SHA-1 as an old client's would.
        keys.KeyGen("rsa", "user");
        File.Copy(keys.PathOf("user"), rig.PathOf("user"), overwrite: true);
        File.Copy(keys.PathOf("user.pub"), rig.PathOf("user.pub"), overwrite: true);
        File.Copy(keys.PathOf("user.pub"), rig.PathOf("authorized_keys"), overwrite: true);
        string[] old =
        [
            "-o", "HostKeyAlgorithms=ssh-rsa", "-o", $"KexAlgorithms={OldKex}", "-o", $"Ciphers={cipher}", "-o", $"MACs={mac}",
            "-o", "PubkeyAcceptedAlgorithms=ssh-rsa",
        ];
        SshServerSettings plain = rig.Settings(new SshSessionPolicy { AllowExec = true }) with
        {
            HostKeys = [new SshHostKey(hostKey)],
            Exec = static (_, _) => Task.FromResult(7),
        };
        foreach (bool named in (bool[])[false, true])
        {
            SshServerSettings settings = named ? plain with { Algorithms = SshAlgorithms.Legacy(SshRole.Server) } : plain;
            await using SshServerListener listener = await SshRig.ListenAsync(settings);
            int port = listener.LocalEndPoint.Port;
            string known = rig.PathOf($"old-{port}");
            File.WriteAllText(known, $"[127.0.0.1]:{port} {host[0]} {host[1]}\n");
            SshRig.Client client = rig.Start(port, known, old, ["x"]);
            client.Process.StandardInput.Close();
            var run = await client.ExitAsync();
            if (named)
            {
                Assert.True(run.Code == 7, run.Log);
                Assert.Contains($"cipher: {cipher} MAC: {mac}", run.Log, StringComparison.Ordinal);
            }
            else
            {
                Assert.Equal(255, run.Code);
                Assert.Contains("no matching", run.Log, StringComparison.Ordinal);
            }
        }
    }

    // Old authorities sign certificates with SHA-1; both sides take that only when the authority algorithms name it.
    [Fact]
    public async Task AHostCertificateSignedWithSshRsaNeedsTheAuthorityAlgorithmNamed()
    {
        using var keys = new Scratch();
        keys.KeyGen("rsa", "ca");
        keys.KeyGen("ed25519", "host");
        Scratch.Sign("-s", keys.PathOf("ca"), "-t", "ssh-rsa", "-h", "-I", "host", "-n", "127.0.0.1", keys.PathOf("host.pub"));
        await using SshdFixture sshd = await SshdFixture.StartAsync(
            $"HostKey {keys.PathOf("host")}\nHostCertificate {keys.PathOf("host-cert.pub")}\nHostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com");
        File.WriteAllText(sshd.KnownHosts, "@cert-authority * " + File.ReadAllText(keys.PathOf("ca.pub")));
        SshAlgorithmPreferences named = SshAlgorithms.Default(SshRole.Client);
        named = named with { CertificateAuthority = named.CertificateAuthority.Add("ssh-rsa") };

        await Assert.ThrowsAsync<SshHostKeyMismatchException>(() => sshd.ConnectAsync());
        await using SshConnection connection = await sshd.ConnectAsync(change: s => s with { Algorithms = named });
    }

    [Fact]
    public async Task AnSshRsaHostCertificateWorksBothWaysWhenNamed()
    {
        using var rig = new SshRig();
        using var keys = new Scratch();
        keys.KeyGen("rsa", "ca");
        keys.KeyGen("rsa", "host");
        Scratch.Sign("-s", keys.PathOf("ca"), "-t", "ssh-rsa", "-h", "-I", "host", "-n", "127.0.0.1", keys.PathOf("host.pub"));
        const string Algorithm = "ssh-rsa-cert-v01@openssh.com";
        string authority = "@cert-authority * " + File.ReadAllText(keys.PathOf("ca.pub"));
        SshAlgorithmPreferences named = SshAlgorithms.Default(SshRole.Client);
        named = named with { HostKey = [Algorithm], CertificateAuthority = named.CertificateAuthority.Add("ssh-rsa") };
        await using (SshdFixture sshd = await SshdFixture.StartAsync(
            $"HostKey {keys.PathOf("host")}\nHostCertificate {keys.PathOf("host-cert.pub")}\nHostKeyAlgorithms {Algorithm}"))
        {
            File.WriteAllText(sshd.KnownHosts, authority);
            await using SshConnection connection = await sshd.ConnectAsync(change: s => s with { Algorithms = named });
        }

        using ISigningKey hostKey = keys.Read("host");
        SshCertificate certificate = SshCertificate.ParseLine(File.ReadAllText(keys.PathOf("host-cert.pub")));
        SshServerSettings settings = rig.Settings(new SshSessionPolicy { AllowExec = true }) with
        {
            HostKeys = [new SshHostKey(hostKey, certificate)],
            Exec = static (_, _) => Task.FromResult(7),
            Algorithms = SshAlgorithms.Legacy(SshRole.Server),
        };
        await using SshServerListener listener = await SshRig.ListenAsync(settings);
        string known = rig.PathOf("authority");
        File.WriteAllText(known, authority);
        SshRig.Client client = rig.Start(listener.LocalEndPoint.Port, known,
            ["-o", $"HostKeyAlgorithms={Algorithm}", "-o", "CASignatureAlgorithms=+ssh-rsa"], ["x"]);
        client.Process.StandardInput.Close();
        var run = await client.ExitAsync();
        Assert.True(run.Code == 7, run.Log);
    }

    [Fact]
    public async Task AUserCertificateSignedWithSshRsaNeedsTheAuthorityAlgorithmNamed()
    {
        using var rig = new SshRig();
        using var keys = new Scratch();
        keys.KeyGen("rsa", "ca");
        Scratch.Sign("-s", keys.PathOf("ca"), "-t", "ssh-rsa", "-I", "user", "-n", "alice", rig.PathOf("user.pub"));
        SshServerSettings plain = rig.Settings(new SshSessionPolicy { AllowExec = true }) with
        {
            Authenticator = SshAuthenticators.CertificateAuthorities(SshPublicKey.ParseAuthorizedKey(File.ReadAllText(keys.PathOf("ca.pub")))),
            Exec = static (_, _) => Task.FromResult(7),
        };
        SshAlgorithmPreferences named = SshAlgorithms.Default(SshRole.Server);
        named = named with { CertificateAuthority = named.CertificateAuthority.Add("ssh-rsa") };
        foreach (bool allowed in (bool[])[false, true])
        {
            await using SshServerListener listener = await SshRig.ListenAsync(allowed ? plain with { Algorithms = named } : plain);
            var run = await rig.RunAsync(listener.LocalEndPoint.Port, ["-o", "CertificateFile=" + rig.PathOf("user-cert.pub")], "x");
            Assert.True(run.Code == (allowed ? 7 : 255), run.Log);
        }
    }

    [Fact]
    public async Task AFipsClientWorksWithAFipsSshdAndNotWithOneWithoutApprovedAlgorithms()
    {
        using var keys = new Scratch();
        keys.KeyGen("ecdsa", "host");
        keys.KeyGen("ecdsa", "user");
        using ISigningKey user = keys.Read("user");
        SshAlgorithmPreferences fips = SshAlgorithms.Fips(SshRole.Client);
        string kex = SshAlgorithms.Available(fips).KeyExchange[0];
        string host = $"LogLevel DEBUG1\nHostKey {keys.PathOf("host")}\n";
        await using (SshdFixture sshd = await SshdFixture.StartAsync(host
            + $"HostKeyAlgorithms ecdsa-sha2-nistp256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp256\nKexAlgorithms {kex}\n"
            + "Ciphers aes256-gcm@openssh.com\nMACs hmac-sha2-256"))
        {
            sshd.Authorize(keys.PathOf("user.pub"));
            File.AppendAllText(sshd.KnownHosts, $"[127.0.0.1]:{sshd.Port} {File.ReadAllText(keys.PathOf("host.pub"))}");
            await using SshConnection connection = await SshConnection.ConnectAsync(sshd.Settings(user) with { Algorithms = fips })
                .WaitAsync(Servers.Patience);
            Assert.Equal("ok\n", (await connection.RunAsync("echo ok").WaitAsync(Servers.Patience)).StandardOutput);
            Assert.Contains($"kex: algorithm: {kex}", sshd.Log, StringComparison.Ordinal);
            Assert.Contains("cipher: aes256-gcm@openssh.com", sshd.Log, StringComparison.Ordinal);
        }

        await using SshdFixture modern = await SshdFixture.StartAsync(
            "KexAlgorithms curve25519-sha256\nCiphers chacha20-poly1305@openssh.com");
        SshNegotiationException error = await Assert.ThrowsAsync<SshNegotiationException>(
            () => SshConnection.ConnectAsync(modern.Settings(user) with { Algorithms = fips }).WaitAsync(Servers.Patience));
        // Where the build lacks ChaCha20-Poly1305 nothing would fix the cipher, so that is what the error reports first.
        Assert.Equal(SshAlgorithms.IsAvailable("chacha20-poly1305@openssh.com") ? SshAlgorithmCategory.KeyExchange : SshAlgorithmCategory.Cipher,
            error.Category);
    }

    [Fact]
    public async Task SshReachesAFipsServerWithApprovedAlgorithmsOnly()
    {
        using var rig = new SshRig();
        using var keys = new Scratch();
        keys.KeyGen("ecdsa", "host");
        using ISigningKey hostKey = keys.Read("host");
        keys.KeyGen("ecdsa", "user");
        File.Copy(keys.PathOf("user"), rig.PathOf("user"), overwrite: true);
        File.Copy(keys.PathOf("user.pub"), rig.PathOf("user.pub"), overwrite: true);
        File.Copy(keys.PathOf("user.pub"), rig.PathOf("authorized_keys"), overwrite: true);
        SshServerSettings settings = rig.Settings(new SshSessionPolicy { AllowExec = true }) with
        {
            HostKeys = [new SshHostKey(hostKey)],
            Exec = static (_, _) => Task.FromResult(7),
            Algorithms = SshAlgorithms.Fips(SshRole.Server),
        };
        await using SshServerListener listener = await SshRig.ListenAsync(settings);
        int port = listener.LocalEndPoint.Port;
        string known = rig.PathOf($"fips-{port}");
        File.WriteAllText(known, $"[127.0.0.1]:{port} {File.ReadAllText(keys.PathOf("host.pub"))}");
        SshRig.Client client = rig.Start(port, known, [], ["x"]);
        client.Process.StandardInput.Close();
        var run = await client.ExitAsync();
        Assert.True(run.Code == 7, run.Log);
        Assert.Contains("host key algorithm: ecdsa-sha2-nistp256", run.Log, StringComparison.Ordinal);
    }

    private sealed class Scratch : IDisposable
    {
        private readonly string _directory;

        public Scratch()
        {
            Assert.SkipUnless(Environment.GetEnvironmentVariable("ONESSH_OPENSSH") is not null && !OperatingSystem.IsWindows(),
                "Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
            _directory = Directory.CreateTempSubdirectory("ol-").FullName;
        }

        public string PathOf(string name) => Path.Combine(_directory, name);

        public void KeyGen(string type, string name) => SshdFixture.KeyGen("-t", type, "-N", "", "-f", PathOf(name));

        public static void Sign(params string[] arguments) => SshdFixture.KeyGen(arguments);

        public ISigningKey Read(string name) => SshKeyFile.Read(File.ReadAllBytes(PathOf(name)));

        public void Dispose() => Directory.Delete(_directory, recursive: true);
    }
}
