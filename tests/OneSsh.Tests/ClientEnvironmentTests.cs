using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Destinations, the environment the one-line calls read, and signature encoding.</summary>
public class ClientEnvironmentTests
{
    private sealed class NoVerifier : ISshHostKeyVerifier
    {
        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) => default;
    }

    [Theory]
    [InlineData("host", null, "host", null)]
    [InlineData("me@host", "me", "host", null)]
    [InlineData("a@b@host", "a@b", "host", null)]
    [InlineData("::1", null, "::1", null)]
    [InlineData("me@[::1]", "me", "::1", null)]
    [InlineData("host:22", null, "host:22", null)]
    [InlineData("ssh://host", null, "host", null)]
    [InlineData("ssh://host/", null, "host", null)]
    [InlineData("ssh://me@127.0.0.1:2222", "me", "127.0.0.1", 2222)]
    [InlineData("ssh://me%40corp@host:1", "me@corp", "host", 1)]
    [InlineData("ssh://[2001:db8::1]:65535", null, "2001:db8::1", 65535)]
    [InlineData("ssh://me@[fe80::1%25eth0]", "me", "fe80::1%eth0", null)]
    public void DestinationsParse(string text, string? user, string host, int? port) =>
        Assert.Equal(new SshDestination(user, host, port), SshDestination.Parse(text));

    [Theory]
    [InlineData("")]
    [InlineData("@host")]
    [InlineData("me@")]
    [InlineData("-oProxyCommand=x")]
    [InlineData("me@-host")]
    [InlineData("-me@host")]
    [InlineData("ho st")]
    [InlineData("host;rm")]
    [InlineData("$(x)")]
    [InlineData("ssh://")]
    [InlineData("ssh://host/path")]
    [InlineData("ssh://host//")]
    [InlineData("ssh://host?q")]
    [InlineData("ssh://host#f")]
    [InlineData("ssh://me:pw@host")]
    [InlineData("ssh://me;fingerprint=x@host")]
    [InlineData("ssh://a@b@host")]
    [InlineData("ssh://::1")]
    [InlineData("ssh://[host]")]
    [InlineData("ssh://[::1]x")]
    [InlineData("ssh://[::1")]
    [InlineData("ssh://host:0")]
    [InlineData("ssh://host:65536")]
    [InlineData("ssh://host:+1")]
    [InlineData("ssh://ho%73t")]
    [InlineData("sftp://host")]
    public void OtherDestinationsAreArgumentErrors(string text) =>
        Assert.ThrowsAny<ArgumentException>(() => SshDestination.Parse(text));

    [Fact]
    public async Task IdentitiesAndKnownHostsComeFromTheHomeTheEnvironmentNames()
    {
        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        try
        {
            string ssh = Directory.CreateDirectory(Path.Combine(home, ".ssh")).FullName;
            using var ed = Ed25519PrivateKey.Generate();
            using PrivateKeyInfo edInfo = PrivateKeyInfo.FromEd25519(ed);
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using PrivateKeyInfo ecInfo = PrivateKeyInfo.FromAsymmetricAlgorithm(ec);
            WritePrivate(Path.Combine(ssh, "id_ed25519"), SshPrivateKey.Create(edInfo, "test key", default).ToPem());
            WritePrivate(Path.Combine(ssh, "id_ecdsa"), SshPrivateKey.Create(ecInfo, "test key", "pass phrase").ToPem());
            WritePrivate(Path.Combine(ssh, "id_rsa"), "not a key");
            var environment = new SshEnvironment(
                name => name switch { "HOME" => home, "USER" => "tester", _ => null }, systemDirectory: Path.Combine(home, "etc"));

            SshHostConfiguration host = await environment.ResolveAsync(SshDestination.Parse("host"), null, default);
            var notes = new CredentialNotes();
            List<SshPublicKeyCredential> keys = await environment.CredentialsAsync(host, notes, null, new(), default);
            SshClientSettings settings = environment.CreateSettings(host, keys, new NoVerifier());

            Assert.Contains("passphrase", notes.ToString(), StringComparison.Ordinal);
            Assert.Contains("id_ecdsa", notes.ToString(), StringComparison.Ordinal);
            var credential = Assert.IsType<SshPublicKeyCredential>(Assert.Single(settings.Credentials));
            Assert.Equal("ssh-ed25519", credential.PublicKey.TypeName);
            Assert.Equal(("tester", "host", 22), (settings.UserName, settings.Host, settings.Port));
            Assert.Equal(Path.Combine(ssh, "known_hosts"), host.UserKnownHostsFiles[0].Value);

            // A key that others can read is left out, as ssh leaves it out.
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(Path.Combine(ssh, "id_ed25519"), UnixFileMode.UserRead | UnixFileMode.GroupRead);
                notes = new CredentialNotes();
                Assert.Empty(await environment.CredentialsAsync(host, notes, null, new(), default));
                Assert.Contains("others have access", notes.ToString(), StringComparison.Ordinal);
            }
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    private static void WritePrivate(string path, string text)
    {
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }
}

/// <summary>The variables a command or a connection asks for.</summary>
public class SessionEnvironmentTests
{
    [Fact]
    public void TheDictionaryGivenIsCopied()
    {
        var given = new Dictionary<string, string> { ["A"] = "1" };
        var command = new Client.SshCommand("true") { Environment = given };

        given["B"] = "2";

        Assert.Equal(["A"], command.Environment.Keys);
    }
}
