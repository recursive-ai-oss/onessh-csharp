using System.Diagnostics;
using System.Text;
using RecursiveAI.OneSsh.Cli;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Terminal;
using RecursiveAI.OneSsh.Tests.Terminal;

namespace RecursiveAI.OneSsh.Tests.Tool;

public class ToolClientTests
{
    private const string AcceptNew = "-oStrictHostKeyChecking=accept-new";

    [Fact]
    public async Task ExitStatusOutputAndInputAreTheRemoteCommands()
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();

        var said = await rig.RunAsync([AcceptNew, .. rig.To("echo", "a", "-v", "b")]);
        Assert.Equal((0, "a -v b\n"), (said.Status, said.Output));
        Assert.Contains("on stderr", said.Error, StringComparison.Ordinal);
        Assert.Equal(3, (await rig.RunAsync(rig.To("exit", "3"))).Status);
        Assert.Equal(255, (await rig.RunAsync(rig.To("signal"))).Status);
        Assert.Equal("fed in\n", (await rig.RunAsync(rig.To("cat"), "fed in\n")).Output);

        // A shell without a terminal, and one forced onto a terminal that is not there.
        var shell = await rig.RunAsync(rig.To(), "quit\n");
        Assert.Equal((5, "ready terminal=False\r\n"), (shell.Status, shell.Output));
        Assert.Contains("ready terminal=True", (await rig.RunAsync(["-tt", .. rig.To()], "quit\n")).Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithoutATerminalNothingIsAskedAndTheErrorSaysWhatToDo()
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();

        var unknown = await rig.RunAsync(rig.To("exit", "0"));
        Assert.Equal(255, unknown.Status);
        Assert.Contains("StrictHostKeyChecking=accept-new", unknown.Error, StringComparison.Ordinal);
        Assert.False(File.Exists(rig.KnownHosts));

        File.Delete(rig.PathOf(".ssh/id_ed25519"));
        var password = await rig.RunAsync([AcceptNew, .. rig.To("exit", "0")]);
        Assert.Equal(255, password.Status);
        Assert.Contains("password", password.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("-oStrictHostKeyChecking=accept-new")]
    [InlineData("-oStrictHostKeyChecking=no")]
    [InlineData("-oStrictHostKeyChecking=ask")]
    public async Task AChangedHostKeyIsRefused(string option)
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        using var other = OneCrypto.Primitives.Ed25519PrivateKey.Generate();
        using var info = OneCrypto.Pkcs.PrivateKeyInfo.FromEd25519(other);
        string before = $"[127.0.0.1]:{rig.Port} {OneCrypto.Wire.Ssh.SshPrivateKey.Create(info, "", "").PublicKey.ToAuthorizedKey()}\n";
        File.WriteAllText(rig.KnownHosts, before);

        var changed = await rig.RunAsync([option, .. rig.To("exit", "0")]);
        Assert.Equal(255, changed.Status);
        Assert.Contains("ssh-keygen -R", changed.Error, StringComparison.Ordinal);
        Assert.Equal(before, File.ReadAllText(rig.KnownHosts));
    }

    [Theory]
    [InlineData("-Z")]
    [InlineData("-f")]
    [InlineData("--verbose")]
    [InlineData("-oNoSuchKeyword=1")]
    [InlineData("-oHost=x")]
    [InlineData("-oTunnel=yes")]
    [InlineData("-p0")]
    [InlineData("-Lnonsense")]
    public async Task WhatIsNotUnderstoodIsAnError(string option)
    {
        await using ToolRig rig = await ToolRig.StartAsync();

        var refused = await rig.RunAsync([option, "tester@127.0.0.1", "exit", "0"]);
        Assert.Equal(255, refused.Status);
        Assert.NotEmpty(refused.Error);
    }

    [Fact]
    public async Task ABannerIsShownWithoutItsControlCharactersUnlessLogLevelQuietsIt()
    {
        await using ToolRig rig = await ToolRig.StartAsync(banner: "Authorized use only.\r\n\u001b]0;title\u0007end\r\n");
        rig.AddKey();

        var shown = await rig.RunAsync([AcceptNew, .. rig.To("exit", "0")]);
        Assert.Contains("Authorized use only.\n?]0;title?end\n", shown.Error, StringComparison.Ordinal);
        Assert.DoesNotContain('\u001b', shown.Error);
        Assert.Empty(shown.Output);
        var quiet = await rig.RunAsync(["-oLogLevel=ERROR", .. rig.To("exit", "0")]);
        Assert.DoesNotContain("Authorized", quiet.Error, StringComparison.Ordinal);
    }

    // Behaviour observed with OpenSSH 10.6.
    [Fact]
    public async Task RemoteCommandAndRequestTtyAreFollowedAndTheCommandLineWins()
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        Assert.Equal(0, (await rig.RunAsync([AcceptNew, .. rig.To("exit", "0")])).Status);
        const string Remote = "-oRemoteCommand=echo as %r";

        Assert.Equal("as tester\n", (await rig.RunAsync([Remote, .. rig.To()])).Output);
        var both = await rig.RunAsync([Remote, .. rig.To("exit", "0")]);
        Assert.Equal(255, both.Status);
        Assert.Contains("Cannot execute command-line and remote command.", both.Error, StringComparison.Ordinal);
        Assert.Equal(3, (await rig.RunAsync(["-oRemoteCommand=none", .. rig.To("exit", "3")])).Status);

        async Task<string> Shell(params string[] options) => (await rig.RunAsync([.. options, .. rig.To()], "quit\n")).Output;

        Assert.Contains("terminal=True", await Shell("-oRequestTTY=force"), StringComparison.Ordinal);
        Assert.Contains("terminal=False", await Shell("-oRequestTTY=force", "-T"), StringComparison.Ordinal);
        Assert.Contains("terminal=True", await Shell("-oRequestTTY=no", "-tt"), StringComparison.Ordinal);
        var wanted = await rig.RunAsync(["-oRequestTTY=yes", .. rig.To()], "quit\n");
        Assert.Contains("Pseudo-terminal will not be allocated", wanted.Error, StringComparison.Ordinal);

        // A caller that would not run a permitted local command is told so.
        rig.Secret("config", "LocalCommand uptime\nPermitLocalCommand yes\n");
        var request = new SshConfiguredRequest { Destination = "tester@127.0.0.1", ConfigurationFile = rig.PathOf("config") };
        await Assert.ThrowsAsync<SshConfigurationException>(() => SshConfiguredClient.LoadAsync(request));
    }

    [Fact]
    public async Task TheAgentIsForwardedWithAAndNotWithout()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs a Unix socket agent.");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using ToolRig rig = await ToolRig.StartAsync();
        string[] to =
        [
            "-Fnone", "-i" + sshd.UserKey, "-oUserKnownHostsFile=" + sshd.KnownHosts, "-oGlobalKnownHostsFile=none",
            "-p", sshd.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), Environment.UserName + "@127.0.0.1",
            "echo", "${SSH_AUTH_SOCK:-none}",
        ];

        // Nothing has to listen: the server makes its socket when the client asks, and nobody here uses it.
        async Task<string> Seen(params string[] options) =>
            (await rig.RunAsync([.. options, .. to], agentSocket: rig.PathOf("no-agent"))).Output.Trim();

        Assert.Equal("none", await Seen());
        Assert.NotEqual("none", await Seen("-A"));
        Assert.NotEqual("none", await Seen("-a", "-A"));
        Assert.NotEqual("none", await Seen("-oForwardAgent=no", "-A"));
        Assert.Equal("none", await Seen("-A", "-a"));
        Assert.Equal("none", await Seen("-a", "-oForwardAgent=yes"));
    }

    [Fact]
    public async Task AShellStartedToIgnoreHangupsKeepsItsRawTerminal()
    {
        Assert.SkipUnless(TerminalHarness.Unix, "Needs a pseudo-terminal, a POSIX shell and /bin/kill.");
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();

        await using ISshProcess process = await rig.OnTerminalAsync(
            $"trap '' HUP; sh -c 'echo $$ >pid; exec \"$@\"' sh '{ToolRig.Executable().Host}' '{ToolRig.Executable().Tool}' {AcceptNew} "
            + $"-p {rig.Port} tester@127.0.0.1; echo status=$?");
        await TerminalHarness.ReadUntilAsync(process.StandardOutput, "ready terminal=True");
        using (Process kill = Process.Start("/bin/kill", ["-HUP", File.ReadAllText(rig.PathOf("pid")).Trim()]))
        {
            await kill.WaitForExitAsync();
        }

        await Task.Delay(500);

        // Without an Enter: only a raw terminal passes this on.
        await TerminalHarness.WriteAsync(process, "quit");
        await TerminalHarness.ReadUntilAsync(process.StandardOutput, "status=5");
    }

    [Fact]
    public async Task TheFirstUserAndPortWinAsWithSsh()
    {
        await using ToolRig rig = await ToolRig.StartAsync();

        async Task<string> Resolved(params string[] args) => (await rig.RunAsync(["-v", "-Fnone", .. args, "true"])).Error;

        Assert.Contains("port 1 user a", await Resolved("-p1", "-la", "ssh://b@127.0.0.1:2"), StringComparison.Ordinal);
        Assert.Contains("port 2 user b", await Resolved("ssh://b@127.0.0.1:2", "-p1", "-la"), StringComparison.Ordinal);
        Assert.Contains("port 3 user c", await Resolved("-oPort=3", "-p4", "-oUser=c", "-ld", "127.0.0.1"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnUnknownHostKeyAPasswordAndAPassphraseAreAskedForOnTheTerminal()
    {
        Assert.SkipUnless(TerminalHarness.Unix, "Needs a pseudo-terminal and a POSIX shell.");
        await using ToolRig rig = await ToolRig.StartAsync();

        // Refused first: nothing is recorded.
        await using (ISshProcess no = await rig.OnTerminalAsync($"onessh -p {rig.Port} tester@127.0.0.1 exit 0 >out; echo status=$?"))
        {
            await TerminalHarness.ReadUntilAsync(no.StandardOutput, "(yes/no/[fingerprint])? ");
            await TerminalHarness.WriteAsync(no, "no\n");
            await TerminalHarness.ReadUntilAsync(no.StandardOutput, "status=255");
            Assert.False(File.Exists(rig.KnownHosts));
        }

        // Standard input and output are redirected: the questions still come to the terminal, and the password is not echoed.
        await using (ISshProcess yes = await rig.OnTerminalAsync($"echo piped | onessh -p {rig.Port} tester@127.0.0.1 cat >out; echo status=$?"))
        {
            var seen = new StringBuilder();
            await TerminalHarness.ReadUntilAsync(yes.StandardOutput, "(yes/no/[fingerprint])? ", seen);
            await TerminalHarness.WriteAsync(yes, "yes\n");
            await TerminalHarness.ReadUntilAsync(yes.StandardOutput, "password: ", seen);
            await TerminalHarness.WriteAsync(yes, "wrong\n");
            seen.Clear();
            await TerminalHarness.ReadUntilAsync(yes.StandardOutput, "password: ", seen);
            await TerminalHarness.WriteAsync(yes, ToolRig.Password + "\n");
            string all = await TerminalHarness.ReadUntilAsync(yes.StandardOutput, "status=0", seen);
            Assert.DoesNotContain("sesame", all, StringComparison.Ordinal);
            Assert.Equal("piped\n", File.ReadAllText(rig.PathOf("out")));
            Assert.NotEmpty(File.ReadAllText(rig.KnownHosts));
        }

        rig.AddKey("a passphrase");
        await using ISshProcess key = await rig.OnTerminalAsync($"onessh -p {rig.Port} tester@127.0.0.1 exit 4; echo status=$?");
        var shown = new StringBuilder();
        await TerminalHarness.ReadUntilAsync(key.StandardOutput, "Enter passphrase for key", shown);
        await TerminalHarness.ReadUntilAsync(key.StandardOutput, ": ", shown);
        await TerminalHarness.WriteAsync(key, "a passphrase\n");
        Assert.DoesNotContain("a passphrase", await TerminalHarness.ReadUntilAsync(key.StandardOutput, "status=4", shown), StringComparison.Ordinal);
    }

    [Fact]
    public async Task EveryWayOutOfAQuestionEndsTheToolAndLeavesTheTerminalAsItWas()
    {
        Assert.SkipUnless(TerminalHarness.Unix, "Needs a pseudo-terminal and a POSIX shell.");
        await using ToolRig rig = await ToolRig.StartAsync();

        async Task AskedAsync(string option, string question, Func<ISshProcess, Task> leave)
        {
            await using ISshProcess process = await rig.OnTerminalAsync(
                $"stty -g >before; onessh {option} -p {rig.Port} tester@127.0.0.1 exit 0; echo status=$?; stty -g >after; echo done");
            var seen = new StringBuilder();
            await TerminalHarness.ReadUntilAsync(process.StandardOutput, question, seen);
            await leave(process);
            await TerminalHarness.ReadUntilAsync(process.StandardOutput, "done", seen);
            Assert.Contains("status=255", seen.ToString(), StringComparison.Ordinal);
            Assert.Equal(File.ReadAllText(rig.PathOf("before")), File.ReadAllText(rig.PathOf("after")));
        }

        Func<ISshProcess, Task> Type(string text) => process => TerminalHarness.WriteAsync(process, text);

        // The host key question: an answer, end of input (Ctrl+D) and Ctrl+C.
        const string HostKey = "(yes/no/[fingerprint])? ";
        await AskedAsync("", HostKey, Type("no\n"));
        await AskedAsync("", HostKey, Type("\u0004"));
        await AskedAsync("", HostKey, Type("\u0003"));

        // The password question: Ctrl+C, end of input at each try, and a server that has gone by the time of the answer.
        const string Password = "password: ";
        await AskedAsync(AcceptNew, Password, Type("\u0003"));
        await AskedAsync(AcceptNew, Password, async process =>
        {
            for (int attempt = 1; attempt < 3; attempt++)
            {
                await TerminalHarness.WriteAsync(process, "\u0004");
                await TerminalHarness.ReadUntilAsync(process.StandardOutput, Password);
            }

            await TerminalHarness.WriteAsync(process, "\u0004");
        });
        await AskedAsync(AcceptNew, Password, async process =>
        {
            await rig.StopServerAsync();
            await TerminalHarness.WriteAsync(process, ToolRig.Password + "\n");
        });
    }

    [Fact]
    public async Task TheTerminalIsRestoredHoweverTheToolEnds()
    {
        Assert.SkipUnless(TerminalHarness.Unix, "Needs a pseudo-terminal, a POSIX shell and /bin/kill.");
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        string run = $"'{ToolRig.Executable().Host}' '{ToolRig.Executable().Tool}' {AcceptNew} -p {rig.Port} tester@127.0.0.1";

        // A shell that ends by itself; then one killed while the terminal is raw; then a password prompt that is interrupted.
        foreach ((string signal, string marker) in new[] { ("", "ready terminal=True"), ("TERM", "ready terminal=True"), ("HUP", "ready terminal=True"), ("TERM", "password: ") })
        {
            if (marker == "password: ")
            {
                File.Delete(rig.PathOf(".ssh/id_ed25519"));
            }

            // The inner shell becomes the tool, so its number is the tool's.
            await using ISshProcess process = await rig.OnTerminalAsync(
                $"stty -g >before; sh -c 'echo $$ >pid; exec \"$@\"' sh {run}; echo status=$?; stty -g >after; echo done");
            var seen = new StringBuilder();
            await TerminalHarness.ReadUntilAsync(process.StandardOutput, marker, seen);
            if (signal.Length == 0)
            {
                await TerminalHarness.WriteAsync(process, "quit");
                await TerminalHarness.ReadUntilAsync(process.StandardOutput, "status=5", seen);
            }
            else
            {
                using Process kill = Process.Start("/bin/kill", ["-" + signal, File.ReadAllText(rig.PathOf("pid")).Trim()]);
                await kill.WaitForExitAsync();
            }

            await TerminalHarness.ReadUntilAsync(process.StandardOutput, "done", seen);
            Assert.Equal(File.ReadAllText(rig.PathOf("before")), File.ReadAllText(rig.PathOf("after")));
        }
    }

    [Theory]
    [InlineData('L', "8080:host:80", "LocalForward \"8080\" \"host:80\"")]
    [InlineData('L', ":8080:host:80", "LocalForward \"*:8080\" \"host:80\"")]
    [InlineData('L', "[::1]:8080:[::2]:80", "LocalForward \"[::1]:8080\" \"[::2]:80\"")]
    [InlineData('L', "8080:/run/x.sock", "LocalForward \"8080\" \"/run/x.sock\"")]
    [InlineData('L', "/tmp/l.sock:host:80", "LocalForward \"/tmp/l.sock\" \"host:80\"")]
    [InlineData('R', "0:localhost:22", "RemoteForward \"0\" \"localhost:22\"")]
    [InlineData('R', "1080", "RemoteForward \"1080\"")]
    [InlineData('D', "127.0.0.1:1080", "DynamicForward \"127.0.0.1:1080\"")]
    public void ForwardingsBecomeConfigurationLines(char letter, string given, string line) =>
        Assert.Equal(line, OptionLines.Forward(letter, given));

    [Theory]
    [InlineData("file", null, "file")]
    [InlineData("./a:b", null, "./a:b")]
    [InlineData("dir/a:b", null, "dir/a:b")]
    [InlineData("host:", "host", ".")]
    [InlineData("u@h:~/x", "u@h", "x")]
    [InlineData("u@[::1]:/x", "u@[::1]", "/x")]
    [InlineData("[::1]:x", "[::1]", "x")]
    [InlineData("scp://u@h:2/x/y", "ssh://u@h:2", "x/y")]
    [InlineData("scp://h//abs", "ssh://h", "/abs")]
    public void ScpOperandsAreReadAsScpReadsThem(string operand, string? destination, string path) =>
        Assert.Equal(new CopyCommand.Location(destination, path), CopyCommand.Parse(operand));
}
