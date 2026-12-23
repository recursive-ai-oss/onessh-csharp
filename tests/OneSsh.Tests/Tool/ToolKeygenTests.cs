using System.Diagnostics;
using System.Net;
using System.Text;
using RecursiveAI.OneSsh.Server;
using OneSsh.Tests.Server;

namespace RecursiveAI.OneSsh.Tests.Tool;

/// <summary><c>onessh keygen</c> against OpenSSH: each artefact made by one and read by the other. Skipped unless
/// ONESSH_OPENSSH names an installation.</summary>
public sealed class ToolKeygenTests : IDisposable
{
    private static readonly string? OpenSsh = Environment.GetEnvironmentVariable("ONESSH_OPENSSH");

    private readonly string _directory = Directory.CreateTempSubdirectory("onessh-keygen-").FullName;

    public ToolKeygenTests()
    {
        if (OpenSsh is null || OperatingSystem.IsWindows())
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        foreach (string name in new[] { "ca", "user", "other" })
        {
            SshdFixture.KeyGen("-t", "ed25519", "-N", "", "-C", $"test {name} key", "-f", PathOf(name));
        }

        SshdFixture.KeyGen("-t", "rsa", "-b", "3072", "-N", "", "-C", "test rsa key", "-f", PathOf("rsa"));
        SshdFixture.KeyGen("-t", "ecdsa", "-b", "384", "-N", "", "-C", "test ecdsa key", "-f", PathOf("ecdsa"));
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string PathOf(string name) => Path.Combine(_directory, name);

    private sealed record Ran(int Code, string Output, string Error);

    private async Task<Ran> Run(string program, params string[] arguments)
    {
        var start = new ProcessStartInfo(program, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = _directory,
        };
        start.Environment["HOME"] = _directory;
        start.Environment["TZ"] = "UTC";
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("SSH_ASKPASS");
        start.Environment.Remove("DISPLAY");
        using Process process = Process.Start(start)!;
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return new(process.ExitCode, await output, await error);
    }

    // In a session of its own, so that nothing can be asked on a terminal.
    private Task<Ran> Tool(params string[] arguments)
    {
        (string host, string tool) = ToolRig.Executable();
        return OperatingSystem.IsLinux()
            ? Run("setsid", ["--wait", host, tool, "keygen", .. arguments])
            : Run(host, [tool, "keygen", .. arguments]);
    }

    private Task<Ran> KeyGen(params string[] arguments) => Run(Path.Combine(OpenSsh!, "bin", "ssh-keygen"), arguments);

    private static async Task<string> Succeeds(Task<Ran> ran)
    {
        Ran result = await ran;
        Assert.True(result.Code == 0, result.Error + result.Output);
        return result.Output;
    }

    // Without the first line, which names the file, and what each program calls the key types.
    private static string[] Described(string listing) =>
    [
        .. listing.Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1).Select(l => l.Trim())
            .Where(l => !l.StartsWith("Public key:", StringComparison.Ordinal) && !l.StartsWith("Signing CA:", StringComparison.Ordinal)),
    ];

    [Theory]
    [InlineData("ca", "user")]
    [InlineData("rsa", "ecdsa")]
    [InlineData("ecdsa", "rsa")]
    public async Task SshKeygenReadsOurCertificatesAsWeReadThem(string ca, string subject)
    {
        await Succeeds(Tool("-s", PathOf(ca), "-I", "who is it", "-n", "alice,bob", "-z", "42", "-V", "20260101Z:20360101123000Z",
            "-O", "no-x11-forwarding", "-O", "force-command=printf forced", "-O", "source-address=127.0.0.0/8,::1/128",
            "-O", "extension:note@example.com=hello", PathOf(subject + ".pub")));
        string certificate = PathOf(subject + "-cert.pub");

        string theirs = await Succeeds(KeyGen("-L", "-f", certificate));
        string ours = await Succeeds(Tool("-L", "-f", certificate));

        Assert.Contains("force-command printf forced", theirs, StringComparison.Ordinal);
        Assert.DoesNotContain("permit-X11-forwarding", theirs, StringComparison.Ordinal);
        Assert.Contains("from 2026-01-01T00:00:00 to 2036-01-01T12:30:00", ours, StringComparison.Ordinal);
        foreach (string expected in new[] { "Key ID: \"who is it\"", "Serial: 42", "alice", "bob", "permit-pty", "note@example.com" })
        {
            Assert.Contains(expected, theirs, StringComparison.Ordinal);
            Assert.Contains(expected, ours, StringComparison.Ordinal);
        }

        Assert.EndsWith($" test {subject} key\n", File.ReadAllText(certificate), StringComparison.Ordinal);
        Assert.True(OperatingSystem.IsWindows() || (File.GetUnixFileMode(certificate) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0);
    }

    [Fact]
    public async Task WeReadTheCertificatesSshKeygenMakes()
    {
        await Succeeds(KeyGen("-q", "-s", PathOf("ca"), "-h", "-I", "their host", "-n", "a.example,*.b.example", "-z", "9",
            "-V", "20260101Z:forever", PathOf("user.pub")));

        string theirs = await Succeeds(KeyGen("-L", "-f", PathOf("user-cert.pub")));
        string ours = await Succeeds(Tool("-L", "-f", PathOf("user-cert.pub")));

        Assert.Equal(
            Described(theirs).Where(l => !l.StartsWith("Type:", StringComparison.Ordinal)),
            Described(ours).Where(l => !l.StartsWith("Type:", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task AKeyIsNeverWrittenOverAndAPrivateKeyIsNeverShown()
    {
        string secret = File.ReadAllLines(PathOf("user"))[1];
        byte[] other = File.ReadAllBytes(PathOf("other.pub"));
        File.Copy(PathOf("other.pub"), PathOf("user-cert.pub"));

        Ran[] refused =
        [
            await Tool("-s", PathOf("ca"), "-I", "x", "-n", "alice", PathOf("user.pub")),
            await Tool("-s", PathOf("ca"), "-I", "x", "-n", "alice", PathOf("user")),
            await Tool("-k", "-f", PathOf("user"), PathOf("other.pub")),
            await Tool("-k", "-f", PathOf("other.pub"), PathOf("user.pub")),
            await Tool("-k", "-u", "-f", PathOf("user"), PathOf("other.pub")),
            await Tool("-k", "-f", PathOf("new"), PathOf("user")),
            await Tool("-Q", "-f", PathOf("user"), PathOf("other.pub")),
            await Tool("-L", "-f", PathOf("user")),
            await Tool("-s", PathOf("ca"), "-I", "x", PathOf("other.pub")),
        ];

        Assert.All(refused, ran =>
        {
            Assert.Equal(255, ran.Code);
            Assert.DoesNotContain(secret, ran.Output + ran.Error, StringComparison.Ordinal);
        });
        Assert.Equal(other, File.ReadAllBytes(PathOf("user-cert.pub")));
        Assert.Equal(other, File.ReadAllBytes(PathOf("other.pub")));
        Assert.Contains(secret, File.ReadAllText(PathOf("user")), StringComparison.Ordinal);
        Assert.False(File.Exists(PathOf("new")));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    [Fact]
    public async Task ALinkIsReplacedAndWhatItNamesIsLeftAlone()
    {
        SshdFixture.KeyGen("-t", "ed25519", "-N", "test passphrase", "-C", "test ca key", "-f", PathOf("locked"));
        string victim = File.ReadAllText(PathOf("other"));

        // The link appears while the passphrase is being asked for: after the output was looked at, before it is written.
        File.WriteAllText(PathOf("ask"), $"#!/bin/sh\nln -s '{PathOf("other")}' '{PathOf("user-cert.pub")}'\necho 'test passphrase'\n");
        SetMode(PathOf("ask"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        (string host, string tool) = ToolRig.Executable();
        await Succeeds(Run("/usr/bin/env", $"SSH_ASKPASS={PathOf("ask")}", "SSH_ASKPASS_REQUIRE=force", host, tool, "keygen",
            "-s", PathOf("locked"), "-I", "x", "-n", "alice", PathOf("user.pub")));

        Assert.Equal(victim, File.ReadAllText(PathOf("other")));
        Assert.Null(new FileInfo(PathOf("user-cert.pub")).LinkTarget);
        Assert.StartsWith("ssh-ed25519-cert-v01@openssh.com ", File.ReadAllText(PathOf("user-cert.pub")), StringComparison.Ordinal);

        // The same for a list, made or added to.
        await Succeeds(Tool("-k", "-f", PathOf("list")));
        byte[] list = File.ReadAllBytes(PathOf("list"));
        foreach (string[] mode in new string[][] { ["-k"], ["-k", "-u"] })
        {
            File.Delete(PathOf("link"));
            File.CreateSymbolicLink(PathOf("link"), PathOf("list"));
            await Succeeds(Tool([.. mode, "-f", PathOf("link"), PathOf("other.pub")]));
            Assert.Null(new FileInfo(PathOf("link")).LinkTarget);
            Assert.Equal(list, File.ReadAllBytes(PathOf("list")));
        }
    }

    [Theory]
    [InlineData(UnixFileMode.GroupRead)]
    [InlineData(UnixFileMode.OtherRead)]
    [InlineData(UnixFileMode.GroupWrite)]
    public async Task AnAuthorityKeyOthersCanReachSignsNothing(UnixFileMode others)
    {
        SetMode(PathOf("ca"), UnixFileMode.UserRead | UnixFileMode.UserWrite | others);

        Ran ran = await Tool("-s", PathOf("ca"), "-I", "x", "-n", "alice", PathOf("user.pub"));

        Assert.Equal(255, ran.Code);
        Assert.Contains("chmod 600", ran.Error, StringComparison.Ordinal);
        Assert.False(File.Exists(PathOf("user-cert.pub")));
    }

    private static void SetMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }
    }

    private void Specification() => File.WriteAllText(PathOf("spec"),
        $"# test\nserial: 5\nserial: 0x10-0x20\nid: gone\nkey: {File.ReadAllText(PathOf("other.pub"))}"
        + $"sha256: {File.ReadAllText(PathOf("rsa.pub"))}sha1: {File.ReadAllText(PathOf("ecdsa.pub"))}");

    private async Task Certificate(string name, int serial, string id)
    {
        File.Copy(PathOf("user.pub"), PathOf(name + ".pub"));
        await Succeeds(KeyGen("-q", "-s", PathOf("ca"), "-I", id, "-n", "alice", "-z", serial.ToString(System.Globalization.CultureInfo.InvariantCulture),
            PathOf(name + ".pub")));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EachSideAnswersTheSameFromTheOthersRevocationList(bool ours)
    {
        Specification();
        await Certificate("five", 5, "a");
        await Certificate("range", 0x18, "b");
        await Certificate("named", 1, "gone");
        await Certificate("fine", 6, "c");
        Func<string[], Task<Ran>> make = ours ? Tool : KeyGen;
        Func<string[], Task<Ran>> ask = ours ? KeyGen : Tool;

        await Succeeds(make(["-k", "-f", PathOf("krl"), "-s", PathOf("ca.pub"), PathOf("spec")]));

        string[] revoked = ["five-cert.pub", "range-cert.pub", "named-cert.pub", "other.pub", "rsa.pub", "ecdsa.pub"];
        foreach (string file in revoked.Append("fine-cert.pub").Append("user.pub"))
        {
            Ran theirs = await ask(["-Q", "-f", PathOf("krl"), PathOf(file)]);
            Ran own = await make(["-Q", "-f", PathOf("krl"), PathOf(file)]);
            int expected = revoked.Contains(file) ? 1 : 0;
            Assert.Equal((file, expected, expected), (file, theirs.Code, own.Code));
        }

        // Added to, by the other program: what was there stays.
        File.WriteAllText(PathOf("more"), File.ReadAllText(PathOf("user.pub")));
        await Succeeds(ask(["-k", "-u", "-f", PathOf("krl"), PathOf("more")]));
        foreach (string file in revoked.Append("user.pub"))
        {
            Assert.Equal((file, 1), (file, (await make(["-Q", "-f", PathOf("krl"), PathOf(file)])).Code));
        }

        string listing = await Succeeds(Tool("-Q", "-l", "-f", PathOf("krl")));
        Assert.Contains("serial: 5\n", listing, StringComparison.Ordinal);
        Assert.Contains("id: gone\n", listing, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SshdTakesOurCertificateAndRefusesWhatOurListRevokes()
    {
        await Succeeds(Tool("-s", PathOf("ca"), "-I", "tool", "-n", Environment.UserName, "-z", "11", PathOf("user.pub")));
        await Succeeds(Tool("-k", "-f", PathOf("krl")));
        await using SshdFixture sshd = await SshdFixture.StartAsync(
            $"TrustedUserCAKeys {PathOf("ca.pub")}\nRevokedKeys {PathOf("krl")}");

        Task<Ran> Login() => Run(Path.Combine(OpenSsh!, "bin", "ssh"), "-F", "none", "-p",
            sshd.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), "-o", $"UserKnownHostsFile={sshd.KnownHosts}",
            "-o", "GlobalKnownHostsFile=none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
            "-i", PathOf("user"), "127.0.0.1", "true");

        await Succeeds(Login());

        File.WriteAllText(PathOf("spec"), "serial: 11\n");
        await Succeeds(Tool("-k", "-u", "-s", PathOf("ca.pub"), "-f", PathOf("krl"), PathOf("spec")));

        Assert.Equal(255, (await Login()).Code);
        Assert.Contains("revoked", sshd.Log, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SshTakesOurHostCertificateAndRefusesItOnceRevoked()
    {
        SshdFixture.KeyGen("-t", "ed25519", "-N", "", "-C", "test host key", "-f", PathOf("host"));
        await Succeeds(Tool("-s", PathOf("ca"), "-h", "-I", "server", "-n", "certified.example", "-V", "+1h", PathOf("host.pub")));
        File.WriteAllText(PathOf("known"), $"@cert-authority certified.example {File.ReadAllText(PathOf("ca.pub"))}");
        await Succeeds(Tool("-k", "-f", PathOf("krl")));
        await using SshdFixture sshd = await SshdFixture.StartAsync(
            $"HostKey {PathOf("host")}\nHostCertificate {PathOf("host-cert.pub")}");

        Task<Ran> Login() => Run(Path.Combine(OpenSsh!, "bin", "ssh"), "-F", "none", "-p",
            sshd.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), "-o", $"UserKnownHostsFile={PathOf("known")}",
            "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlias=certified.example", "-o", $"RevokedHostKeys={PathOf("krl")}",
            "-o", "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "BatchMode=yes", "-i", sshd.UserKey, "127.0.0.1", "true");

        await Succeeds(Login());

        await Succeeds(Tool("-k", "-u", "-f", PathOf("krl"), PathOf("host-cert.pub")));

        Ran refused = await Login();
        Assert.Equal(255, refused.Code);
        Assert.Contains("revoked", refused.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task OurServerAnswersSshAsSshdDoesAboutRevokedKeys()
    {
        using var rig = new SshRig();
        string list = PathOf("krl");
        await Succeeds(KeyGen("-q", "-k", "-f", list, PathOf("other.pub")));
        SshServerSettings settings = rig.Settings(SshSessionPolicy.None with { AllowExec = true });
        settings = settings with { Authenticator = SshAuthenticators.RevokedKeys(list, settings.Authenticator) };
        settings = settings with { Exec = (_, _) => Task.FromResult(0) };
        await using SshServerListener listener = await SshRig.ListenAsync(settings);

        Assert.Equal(0, (await rig.RunAsync(listener.LocalEndPoint.Port, [], "go")).Code);

        await Succeeds(KeyGen("-q", "-k", "-u", "-f", list, rig.PathOf("user.pub")));
        Assert.Equal(255, (await rig.RunAsync(listener.LocalEndPoint.Port, [], "go")).Code);

        File.Delete(list);
        Assert.Equal(255, (await rig.RunAsync(listener.LocalEndPoint.Port, [], "go")).Code);
    }
}
