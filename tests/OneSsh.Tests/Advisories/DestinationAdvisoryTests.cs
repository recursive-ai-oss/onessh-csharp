using System.Collections.Immutable;
using System.Text;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Runtime;

namespace OneSsh.Tests.Advisories;

/// <summary>A destination may come from an address nobody read, such as a Git URL. No host, user, port or jump host may put an
/// option or a character a shell acts on into a command, or leave a directory in a file path (CVE-2023-51385, CVE-2025-61984
/// and -61985). The tests in <see cref="WindowsDestinationAdvisoryTests"/> need Windows.</summary>
public sealed class DestinationAdvisoryTests : IDisposable
{
    private readonly string _sandbox = Directory.CreateTempSubdirectory("onessh-dest-").FullName;

    public void Dispose() => Directory.Delete(_sandbox, recursive: true);

    private string At(string name) => Path.Combine(_sandbox, name);

    private string Write(string config)
    {
        string path = At("config");
        File.WriteAllText(path, config);
        return path;
    }

    // Each single character of the first planes of text a name could be made of, and some that pass for punctuation elsewhere.
    private static IEnumerable<char> Characters() =>
        Enumerable.Range(0, 0x300).Select(i => (char)i).Concat("\u037e\u2018\u2019\u201c\u201d\u2028\u2029\u202e\u3002\uff02\uff04\uff06\uff1b\uff5c");

    // Every token that carries a name, in every place a name can reach a command or a path.
    private const string EveryCommand = """
        Match exec "m %h %n %r %k %j"
        Match all
        ProxyCommand p %h %n %r %p
        LocalCommand l %h %n %r %k %j
        PermitLocalCommand yes
        RemoteCommand r %h %n %r %k %j
        KnownHostsCommand /bin/x %h %n %r %k %j
        """;

    private const string EveryPath = """
        IdentityFile /keys/%h/%n/%r/%k
        CertificateFile /certificates/%r
        UserKnownHostsFile /known/%h /known/%r
        IdentityAgent /agents/%r
        """;

    private async Task<(SshHostConfiguration?, List<string>)> TryResolveAsync(string file, string host, string? user)
    {
        var run = new List<string>();
        var request = new SshConfigRequest
        {
            Host = host,
            UserName = user,
            LocalUserName = "me",
            HomeDirectory = _sandbox,
            LocalHostName = "here",
            Files = [new SshConfigFile(file) { CheckPermissions = false }],
            RunMatchCommand = (command, _) =>
            {
                run.Add(command.Command);
                return ValueTask.FromResult(false);
            },
        };
        try
        {
            return (await SshConfig.ResolveAsync(request), run);
        }
        catch (Exception e) when (e is ArgumentException or SshConfigurationException)
        {
            return (null, run);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NoCharacterOfAHostOrUserNameReachesACommandUnlessItIsInert(bool inHost)
    {
        string file = Write(EveryCommand);
        string marks = inHost ? ".-_:" : ".-_@+";
        int reached = 0;
        foreach (char c in Characters())
        {
            string name = $"a{c}b";
            (SshHostConfiguration? host, List<string> run) = await TryResolveAsync(file, inHost ? name : "host", inHost ? "user" : name);
            List<string> commands = [.. run];
            if (host is not null)
            {
                reached++;
                commands.Add(host.ProxyCommand!.Value);
                commands.Add(host.Settings.Single(s => s.Keyword == "localcommand").Values[0]);
                commands.Add(host.Settings.Single(s => s.Keyword == "remotecommand").Values[0]);
            }

            if (commands.Count > 0 && !(char.IsLetterOrDigit(c) || marks.Contains(c, StringComparison.Ordinal)))
            {
                Assert.Fail($"U+{(int)c:X4} reached: {string.Join(" | ", commands)}");
            }
        }

        Assert.True(reached >= 62, $"only {reached} names were accepted");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NoCharacterOfAHostOrUserNameChangesWhereAPathPoints(bool inHost)
    {
        string file = Write(EveryPath);
        foreach (string name in Characters().Select(c => $"a{c}b").Append("..").Append(".").Append("../x").Append("x/.."))
        {
            (SshHostConfiguration? host, _) = await TryResolveAsync(file, inHost ? name : "host", inHost ? "user" : name);
            if (host is null)
            {
                continue;
            }

            string[] paths = [.. host.IdentityFiles.Concat(host.CertificateFiles).Concat(host.UserKnownHostsFiles).Select(p => p.Value)];
            foreach (string path in paths)
            {
                string[] parts = path.Split('/');
                Assert.DoesNotContain("..", parts);
                Assert.DoesNotContain(".", parts);
                Assert.Equal(path.StartsWith("/keys/", StringComparison.Ordinal) ? 6 : 3, parts.Length);
                Assert.DoesNotContain(path, char.IsControl);
            }
        }
    }

    [Theory]
    [InlineData("-oProxyCommand=id")]
    [InlineData("-Jx")]
    public async Task ANameIsNeverAnOption(string name)
    {
        string file = Write(EveryCommand);
        foreach ((string host, string user) in new[] { (name, "user"), ("host", name) })
        {
            (SshHostConfiguration? resolved, List<string> run) = await TryResolveAsync(file, host, user);
            Assert.Null(resolved);
            Assert.Empty(run);
        }
    }

    [Theory]
    [InlineData("ssh://host:22;id")]
    [InlineData("ssh://host:$(id)")]
    [InlineData("ssh://host:-1")]
    [InlineData("ssh://host:0")]
    [InlineData("ssh://host:65536")]
    [InlineData("ssh://-oProxyCommand=id")]
    [InlineData("-l@host")]
    [InlineData("user@-host")]
    public void ADestinationWithABadPortOrAnOptionIsNotParsed(string destination) =>
        Assert.Throws<ArgumentException>(() => SshDestination.Parse(destination));

    private SshEnvironment Environment(string config)
    {
        Directory.CreateDirectory(At("home/.ssh"));
        File.WriteAllText(At("home/.ssh/config"), config);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(At("home/.ssh/config"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        var variables = new Dictionary<string, string> { ["HOME"] = At("home"), ["USER"] = "me", ["SHELL"] = "/bin/sh" };
        return new SshEnvironment(name => variables.GetValueOrDefault(name), () => variables.Keys, At("etc"));
    }

    private Task<SshConnection> ConnectAsync(string config) =>
        Ssh.ConnectAsync("target", Environment(config), null, default).WaitAsync(TimeSpan.FromSeconds(30));

    // The jump hosts of a chain are resolved, all of them, before anything is run to reach the first.
    [Theory]
    [InlineData("$(touch${IFS}owned)")]
    [InlineData("`id`")]
    [InlineData("a;b")]
    [InlineData("a|b")]
    [InlineData("a&b")]
    [InlineData("a>b")]
    [InlineData("-oProxyCommand=id")]
    [InlineData("$(id)@host")]
    [InlineData("-l@host")]
    [InlineData("host:22;id")]
    [InlineData("ssh://host:$(id)")]
    public async Task AHostileHopAnywhereInAChainRunsNothing(string hop)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Runs sh.");
        foreach (string chain in new[] { hop, $"good,{hop}", $"good,{hop},good2" })
        {
            string config = $"Host target\n ProxyJump {chain}\nHost *\n ProxyCommand touch '{At("ran")}'; false\n";
            await Assert.ThrowsAsync<SshConfigurationException>(() => ConnectAsync(config));
            Assert.False(File.Exists(At("ran")), chain);
        }
    }

    // The control for the test above: with nothing hostile the first hop's command does run.
    [Fact]
    public async Task TheFirstHopOfAPlainChainIsReached()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Runs sh.");
        string config = $"Host target\n ProxyJump good,good2\nHost *\n ProxyCommand touch '{At("ran")}'; false\n";
        await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(config));
        Assert.True(File.Exists(At("ran")));
    }

    // KnownHostsCommand takes the host's name when it runs, as %H, which the check of the file cannot see.
    [Theory]
    [InlineData("a^b")]
    [InlineData("a%PATH%b")]
    [InlineData("a=b")]
    public async Task KnownHostsCommandIsNotGivenANameACommandMayNotHave(string name)
    {
        (SshHostConfiguration? host, _) = await TryResolveAsync(Write("KnownHostsCommand /bin/echo %H\n"), name, "user");
        var command = new KnownHostsCommand(host!.KnownHostsCommand!, TimeSpan.FromSeconds(10));
        SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(
            () => command.RunAsync("HOSTNAME", name, 22, key: null, default));
        Assert.Contains("may not be used", error.Message, StringComparison.Ordinal);
    }

    private static ConfigTokens Tokens(string host, string user, bool windows) => new(
        new SshConfigRequest { Host = host, LocalUserName = "me", HomeDirectory = "/home" }, host, 22, user, host, "")
    {
        Windows = windows,
    };

    // Windows' rules, which can be checked anywhere.
    [Theory]
    [InlineData(".. ")]
    [InlineData("...")]
    [InlineData(". .")]
    [InlineData(" ")]
    [InlineData("a:stream")]
    [InlineData("c:")]
    [InlineData("a\\b")]
    public void OnWindowsAUserNameCannotLeaveADirectoryInAPath(string user) => Assert.Throws<FormatException>(
        () => Tokens("host", user, windows: true).Expand("/keys/%r/id", "r", environment: false, tilde: false, ConfigUse.Path));

    [Theory]
    [InlineData("a\u02bab")] // best fit makes these quotes
    [InlineData("a\u02b9b")]
    [InlineData("a\u02c8b")]
    [InlineData("fe80::1%PATH")]
    public void OnWindowsACommandTakesNoNameItCouldReadAsSomethingElse(string name) => Assert.Throws<FormatException>(
        () => Tokens(name, "user", windows: true).Expand("p %h", "h", environment: false, tilde: false, ConfigUse.Command));

    [Theory]
    [InlineData("host.example.com.")]
    [InlineData("fe80::1")]
    public void OnWindowsPlainNamesStillGoIntoPaths(string name) => Assert.Equal(
        name, Tokens(name, "user", windows: true).Expand("%h", "h", environment: false, tilde: false, ConfigUse.Path));

    [Fact]
    public void AQuestionForABatchFileHoldsNothingCmdActsOn()
    {
        string safe = AskPass.ForBatchFile("Code\" & calc | x < y > z ^ %PATH% !v! (a)\r\nb");
        Assert.DoesNotContain(safe, c => "\"&|<>^%!()\r\n".Contains(c, StringComparison.Ordinal));
        Assert.StartsWith("Code", safe, StringComparison.Ordinal);
    }
}

/// <summary>Windows only: these run <c>cmd.exe</c>.</summary>
public sealed class WindowsDestinationAdvisoryTests : IDisposable
{
    private readonly string _sandbox = Directory.CreateTempSubdirectory("onessh-win-").FullName;

    public void Dispose() => Directory.Delete(_sandbox, recursive: true);

    [Fact]
    public async Task MatchExecRunsAQuotedCommandAsWritten()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Runs cmd.exe.");
        Assert.True(await SshConfig.RunShellCommandAsync(new SshConfigCommand("if \"a b\"==\"a b\" (exit 0) else (exit 1)", "config", 1)));
    }

    // A server's text, or a file's name, is in the question the askpass program is given.
    [Fact]
    public async Task AQuestionCannotRunACommandThroughABatchAskPass()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Runs cmd.exe.");
        string marker = Path.Combine(_sandbox, "owned");
        string program = Path.Combine(_sandbox, "askpass.cmd");
        File.WriteAllText(program, "@echo off\r\necho answer\r\n");
        var variables = new Dictionary<string, string> { ["SSH_ASKPASS"] = program, ["SSH_ASKPASS_REQUIRE"] = "force" };
        SshPrompts prompts = AskPass.Prompts(name => variables.GetValueOrDefault(name), () => false, null)!;

        char[]? answer = await prompts.Passphrase($"x\" & echo 1>\"{marker}\" & \"", default);

        Assert.Equal("answer", new string(answer));
        Assert.False(File.Exists(marker));
    }
}
