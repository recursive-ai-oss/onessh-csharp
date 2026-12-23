using System.Diagnostics;
using System.Globalization;
using System.Threading;

namespace RecursiveAI.OneSsh.Tests.Tool;

/// <summary>What <c>ssh_config</c> says about the session, and <c>CheckHostIP</c>, in the tool against OpenSSH's server.</summary>
public class ToolSessionSettingsTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private static string Configure(ToolRig rig, SshdFixture sshd, string hostName, params string[] lines)
    {
        rig.Secret("config", $"Host box\n HostName {hostName}\n Port {sshd.Port.ToString(CultureInfo.InvariantCulture)}\n"
            + $" User {Environment.UserName}\n IdentityFile {sshd.UserKey}\n IdentitiesOnly yes\n GlobalKnownHostsFile none\n "
            + string.Join("\n ", lines) + "\n");
        return rig.PathOf("config");
    }

    [Fact]
    public async Task SessionSettingsAndTheLocalCommandAreFollowed()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("Subsystem hello /bin/echo from-the-subsystem");
        await using ToolRig rig = await ToolRig.StartAsync();
        string known = $" UserKnownHostsFile {sshd.KnownHosts}";
        Task<(int Status, string Output, string Error)> Run(string[] lines, params string[] command) =>
            rig.RunAsync(["-F", Configure(rig, sshd, "127.0.0.1", [known, .. lines]), "box", .. command], input: "typed\n");

        var result = await Run([], "cat");
        Assert.Equal((0, "typed\n"), (result.Status, result.Output));

        result = await Run(["StdinNull yes"], "cat;", "echo", "end");
        Assert.Equal((0, "end\n"), (result.Status, result.Output));
        Assert.DoesNotContain("ForkAfterAuthentication", result.Error, StringComparison.Ordinal);

        result = await Run(["ForkAfterAuthentication yes"], "cat;", "echo", "end");
        Assert.Equal((0, "end\n"), (result.Status, result.Output));
        Assert.Contains("cannot go to the background", result.Error, StringComparison.Ordinal);

        result = await Run(["SessionType subsystem"], "hello");
        Assert.Equal((0, "from-the-subsystem\n"), (result.Status, result.Output));
        Assert.NotEqual(0, (await Run(["SessionType subsystem"])).Status);

        string marker = rig.PathOf("ran");
        result = await Run([$"LocalCommand echo %n >> {marker}"], "true");
        Assert.Equal(0, result.Status);
        Assert.False(File.Exists(marker));
        result = await Run([$"LocalCommand echo %n >> {marker}; exit 9", "PermitLocalCommand yes"], "true");
        Assert.Equal(0, result.Status);
        Assert.Equal("box\n", File.ReadAllText(marker));

        // No session: the command is not run, and the connection stays until it is stopped.
        File.Delete(marker);
        using Process stays = rig.Start(
            "-F", Configure(rig, sshd, "127.0.0.1", known, "SessionType none", $"LocalCommand echo up >> {marker}",
                "PermitLocalCommand yes"), "box", "echo", "ran");
        try
        {
            Task<string> output = stays.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
            var watch = Stopwatch.StartNew();
            while (!File.Exists(marker) && watch.Elapsed < Patience)
            {
                await Task.Delay(100, TestContext.Current.CancellationToken);
            }

            await Task.Delay(1000, TestContext.Current.CancellationToken);
            Assert.True(File.Exists(marker));
            Assert.False(stays.HasExited);
            stays.Kill(entireProcessTree: true);
            Assert.Equal("", await output.WaitAsync(Patience));
        }
        finally
        {
            if (!stays.HasExited)
            {
                stays.Kill(entireProcessTree: true);
            }
        }
    }

    // An address on loopback is not checked, and .NET refuses the literal 0.0.0.0 though it reaches a server there. A name for
    // it is given in a hosts file of the tool's own, which takes bubblewrap and unprivileged user namespaces.
    [Fact]
    public async Task CheckHostIpRecordsTheAddressAndRefusesAnotherKeyUnderIt()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/usr/bin/bwrap"), "This needs bubblewrap on Linux.");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.Secret("hosts", "127.0.0.1 localhost\n0.0.0.0 khname\n");
        Assert.SkipUnless((await InOwnHostsAsync(rig, "true")).Status == 0, "bubblewrap cannot make a namespace here.");

        string known = rig.PathOf("known");
        (string host, string tool) = ToolRig.Executable();
        string port = sshd.Port.ToString(CultureInfo.InvariantCulture);
        string[] key = (await File.ReadAllTextAsync(Path.Combine(sshd.Directory, "host_key.pub"), TestContext.Current.CancellationToken))
            .Split(' ');
        string[] Lines(string checking) => ["CheckHostIP yes", "AddressFamily inet", $"UserKnownHostsFile {known}",
            $"StrictHostKeyChecking {checking}", "UpdateHostKeys no"];

        string config = Configure(rig, sshd, "khname", Lines("accept-new"));
        var result = await InOwnHostsAsync(rig, host, tool, "-F", config, "box", "echo", "ok");
        Assert.True(result.Status == 0, result.Error);
        Assert.Equal("ok\n", result.Output);
        Assert.Equal(
            [$"[khname]:{port} {key[0]} {key[1]}", $"[0.0.0.0]:{port} {key[0]} {key[1]}"],
            await File.ReadAllLinesAsync(known, TestContext.Current.CancellationToken));

        // The user's key stands in for some other host key under the address.
        string[] other = (await File.ReadAllTextAsync(sshd.UserKey + ".pub", TestContext.Current.CancellationToken)).Split(' ');
        string changed = $"[khname]:{port} {key[0]} {key[1]}\n[0.0.0.0]:{port} {other[0]} {other[1]}\n";
        await File.WriteAllTextAsync(known, changed, TestContext.Current.CancellationToken);
        config = Configure(rig, sshd, "khname", Lines("yes"));
        result = await InOwnHostsAsync(rig, host, tool, "-F", config, "box", "echo", "ok");
        Assert.Equal((255, ""), (result.Status, result.Output));
        Assert.Contains("0.0.0.0", result.Error, StringComparison.Ordinal);
        Assert.Equal(changed, await File.ReadAllTextAsync(known, TestContext.Current.CancellationToken));
    }

    private static async Task<(int Status, string Output, string Error)> InOwnHostsAsync(ToolRig rig, params string[] command)
    {
        var start = new ProcessStartInfo("/usr/bin/bwrap")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (string word in (string[])["--dev-bind", "/", "/", "--ro-bind", rig.PathOf("hosts"), "/etc/hosts",
            "--die-with-parent", "--new-session", "--", .. command])
        {
            start.ArgumentList.Add(word);
        }

        start.Environment["HOME"] = rig.Directory;
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("SSH_ASKPASS");
        start.Environment.Remove("DISPLAY");
        start.Environment.Remove("WAYLAND_DISPLAY");
        using Process process = Process.Start(start)!;
        process.StandardInput.Close();
        using var limit = new CancellationTokenSource(Patience);
        try
        {
            Task<string> output = process.StandardOutput.ReadToEndAsync(limit.Token);
            Task<string> error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            return (process.ExitCode, await output, await error);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }
}
