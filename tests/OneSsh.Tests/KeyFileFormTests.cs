using System.Net;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>What a key file that cannot be opened says about it. All keys here are test keys; the passphrase of an encrypted
/// one is "test-passphrase" unless it says otherwise.</summary>
public class KeyFileFormTests
{
    // "puttygen -t ed25519" (PuTTY 0.83).
    private const string Putty = """
        PuTTY-User-Key-File-3: ssh-ed25519
        Encryption: none
        Comment: ed25519-key-20261224
        Public-Lines: 2
        AAAAC3NzaC1lZDI1NTE5AAAAIPa8U58xYPdNuEpm6KWnqUvHjVSfQ6LVta22fnXS
        v4QK
        Private-Lines: 1
        AAAAIGcnDmy6IBjn2IT7+IRtUoJXVS51dvGQd/Vthf1lfPQ4
        Private-MAC: 00a08b1213db131e89963e843ebd7db5ae2a78fcb6f2d17a13517f166d808533
        """;

    // "puttygen rsa.ppk -O private-sshcom" (PuTTY 0.83).
    private const string SshCom = """
        ---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----
        Comment: "rsa-key-20261224"
        P2/56wAAA+4AAAA3aWYtbW9kbntzaWdue3JzYS1wa2NzMS1zaGExfSxlbmNyeXB0e3JzYS
        1wa2NzMXYyLW9hZXB9fQAAAARub25lAAADnwAAA5sAAAARAQABAAAH+wfF1XL0C+DpbsNY
        ctvDHdEIkW8PhapVzC4o4sUWoeErwRbt8U9tljCvZ3uyJ1lLejPUOnlC1ruh6PS/E1PqKX
        LeiS+lhHhbrS4LbdtipbtzH6c8z6d+n+K/rq7hGOXbEAQhlI3mbCYvnc7bHgwbziy+28BM
        NljMxBfMp00m37p6Px38+bzWP6/JLI3i5nxdvoGPK1tl6x4F3zB2MSn2Eyl0XwtWBJdSg0
        bdALvIxEP0D1d/INV3n9UvhZ297GGPctJEcBiZwhqjgEbx2Tqh/tnOiAK7eDQQmTkXCH8Z
        rwOlHY+MXZW6k4Ik5dF9GQsQAONcNvdD/MxibqQm91fpcAEAAAgA8NqBH8XCYq94C4ZCHQ
        vulp7cfYNqnn9ljCwr0DzhHGZueK5TrwL61ANo1TqWv9PhafZaeezf+zx4ZLWRuy/51Kpu
        aSXmUw0jMF5mQaoyXU32XEnxRSXPghDgeftfnbXoa61KnnBUzUF7ZaoruQ14QnSAM1ENzN
        BMFOjFwZCB6y+F5Tf0FaFZb1kxd4cs9R8BTKuhJRfK9oRpNo5d0qJoLYvYg9ex6EH2u5mv
        GmE6GB6sq9RhdZbQMCm74dGgUfIvlpnb/uIB9pMZNwcd+qzT36X37R+/mikYCmA8cJ7XOp
        ajml44zMpmHn49n82Nj+DgRRbvhAdKmzbI73tgM1ueoQAABAC0uTcCdmpM/vbQOL+Mm6Jx
        t03zHavDb1nax45TIwwOJpD/dwNrEZHJxcSLYTUFhw8nTK5Z77jo5EiVeCyNDZh6sKUmMZ
        OpDdraLYw+5QHgnDy/I3t1Xe2l+4ryX9IwVJkdO61yFNCwdsnF6sRC6ZjwJVdTY6akosXn
        yAXwjVbDVAAABAD3pGBrteDc0oGJGPbnD121PLaes4RchUBlp3LJEdMC+qGrIjA6gMRARC
        a3LJiDBVF6dunBDw9aznvHRLvicgVbroQ0wR44Zptl4V/yv5Cj2J6Cm5Inh8WErAN2VNZb
        XN2qy3HZGw0ZjsNYfnnl1+Co9X6BdXQuK2878MhqPcpGgQAABAD4+3mEhgCTHzg048YXQ8
        aEbipl/bUEqREHwUsS+sJt2YXGSmgr1YEHhJvOzQrrCJhEDaSBGZz3pNBa3FLaI7ptyHYz
        Cbwyk8SCvlZp/hQj8obviYldi3QAlaWRrpVFHbyzAkDX/y+IRKLQBb1hQQM/f2TTyykxc9
        3wqUrOZNSIIQ==
        ---- END SSH2 ENCRYPTED PRIVATE KEY ----
        """;

    // "openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 2000" (OpenSSL 3.5.5).
    private const string EncryptedPkcs8 = """
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAsdtQYaQS4iTIxnYLI
        KgkiAgIH0DAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQClH0s5RFYuAH6wb9
        VwJhtgRAzWU5uS6AejoQBU7yYqVhEC65Dmqx8w8mMGCHQRzmC7jO3ScwHoih/fiz
        G3r4hm+FyHZOfTDfhdJBWl/T6xDt7A==
        -----END ENCRYPTED PRIVATE KEY-----
        """;

    // As above with "-passout pass:", an empty passphrase.
    private const string EmptyPassphrasePkcs8 = """
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBA0TVv+ZcBuZtO9ehFA
        /HRFAgIH0DAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQSB0PMWggaVkZgApN
        HQ+I3QRA0MTlqoXNTz8tZnFT8lBBscHRenkY5Tof+QR7jZUBEUy8SjSgwGpMtwk2
        zluNwxJ22i6GLKirvhVmZWr268IT2w==
        -----END ENCRYPTED PRIVATE KEY-----
        """;

    [Theory]
    [InlineData(Putty, "PuTTY")]
    [InlineData(SshCom, "ssh.com")]
    public void AForeignKeyFileNamesTheCommandThatConvertsIt(string file, string kind)
    {
        var error = Assert.Throws<NotSupportedException>(() => Open(file, ""));
        Assert.Contains(kind, error.Message, StringComparison.Ordinal);
        Assert.Contains("puttygen <file> -O private-openssh -o <new file>", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnEncryptedPkcs8KeyWithoutAPassphraseAsksForOne()
    {
        var error = Assert.Throws<PkcsPasswordException>(() => Open(EncryptedPkcs8, ""));
        Assert.Equal(PkcsStatus.PasswordRequired, error.Status);

        using var key = (IDisposable)Open(EncryptedPkcs8, "test-passphrase");
    }

    [Fact]
    public void AWrongPassphraseForAPkcs8KeyIsReportedAsWrong()
    {
        var error = Assert.Throws<PkcsPasswordException>(() => Open(EncryptedPkcs8, "not-the-passphrase"));
        Assert.Equal(PkcsStatus.WrongPasswordOrCorrupt, error.Status);
    }

    [Fact]
    public void APkcs8KeyEncryptedWithAnEmptyPassphraseOpensWithoutOne()
    {
        using var key = (IDisposable)Open(EmptyPassphrasePkcs8, "");
    }

    [Fact]
    public async Task APuttyIdentityFileOfAOneLineCallNamesTheCommandThatConvertsIt()
    {
        string home = Directory.CreateTempSubdirectory("ppk").FullName;
        try
        {
            using SshHostKey host = SshHostKey.LoadOrCreate(Path.Combine(home, "host"));
            await using SshServerListener server = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
            {
                HostKeys = [host],
                Authenticator = SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(null)),
            });
            string key = Path.Combine(home, "key.ppk");
            string config = Path.Combine(home, ".ssh", "config");
            Directory.CreateDirectory(Path.GetDirectoryName(config)!);
            File.WriteAllText(key, Putty);
            File.WriteAllText(config, $"Host box\n HostName 127.0.0.1\n Port {server.LocalEndPoint.Port}\n IdentityFile {key}\n"
                + $" IdentitiesOnly yes\n StrictHostKeyChecking accept-new\n UserKnownHostsFile {Path.Combine(home, "known_hosts")}\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                File.SetUnixFileMode(config, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var variables = new Dictionary<string, string> { ["HOME"] = home, ["USERPROFILE"] = home, ["USER"] = "alice", ["USERNAME"] = "alice" };
            var environment = new SshEnvironment(name => variables.GetValueOrDefault(name), () => variables.Keys, Path.Combine(home, "etc"));

            var error = await Assert.ThrowsAsync<SshAuthenticationException>(
                () => Ssh.ConnectAsync("box", environment, null, default).WaitAsync(TimeSpan.FromSeconds(60)));

            Assert.Contains("puttygen <file> -O private-openssh", error.Message, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    private static object Open(string file, string passphrase) =>
        SshKeyFile.Read(System.Text.Encoding.ASCII.GetBytes(file), passphrase);
}
