using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>The keywords of <c>ssh_config</c> that change what a connection does, through the one-line calls against OpenSSH's
/// <c>sshd</c>.</summary>
public class ClientSshdConfigTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private static SshEnvironment Environment(SshdFixture sshd)
    {
        var all = new Dictionary<string, string> { ["HOME"] = sshd.Home, ["USER"] = System.Environment.UserName, ["SHELL"] = "/bin/sh", ["TERM"] = "xterm" };
        return new SshEnvironment(all.GetValueOrDefault, () => all.Keys, Path.Combine(sshd.Home, "etc"));
    }

    // A block named "box" for the fixture's server, with more lines.
    private static void Configure(SshdFixture sshd, params string[] lines)
    {
        string path = Path.Combine(sshd.Home, ".ssh", "config");
        File.WriteAllText(path, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n " + string.Join("\n ", lines) + "\n");
        SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static void SetMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }
    }

    private static string Script(SshdFixture sshd, string name, string body)
    {
        string path = Path.Combine(sshd.Directory, name);
        File.WriteAllText(path, "#!/bin/sh\n" + body + "\n");
        SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }

    private static Task<SshConnection> ConnectAsync(SshEnvironment environment, string destination = "box") =>
        Ssh.ConnectAsync(destination, environment, command: null, default).WaitAsync(Patience);

    private static async Task<string> RunAsync(SshEnvironment environment, string command, string destination = "box")
    {
        await using SshConnection connection = await ConnectAsync(environment, destination);
        SshResult result = await connection.RunAsync(command).WaitAsync(Patience);
        return result.EnsureSuccess().StandardOutput;
    }

    private static string HostKey(SshdFixture sshd)
    {
        string[] fields = File.ReadAllText(Path.Combine(sshd.Directory, "host_key.pub")).Split(' ');
        return fields[0] + " " + fields[1];
    }

    private static async Task<(int Status, string Output, string Error)> ShellAsync(
        SshEnvironment environment, string input, bool inputIsTerminal = false)
    {
        await using SshConnection connection = await ConnectAsync(environment);
        using var device = new ClientShellTests.RedirectedConsole(input, inputIsTerminal);
        using var console = new SshConsole(device);
        int status = await connection.ShellAsync(console, default).WaitAsync(Patience);
        return (status, device.OutputText, device.ErrorText);
    }

    [Fact]
    public async Task ACanonicalNameIsWhatIsConnectedToAndCheckedAndMatched()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        File.WriteAllText(sshd.KnownHosts, $"[localhost]:{sshd.Port} {HostKey(sshd)}\n");
        string path = Path.Combine(sshd.Home, ".ssh", "config");
        File.WriteAllText(path, $"CanonicalizeHostname yes\nCanonicalDomains test.invalid\nCanonicalizePermittedCNAMEs *:localhost\n"
            + $"AddressFamily inet\nHost localhost\n Port {sshd.Port}\n");
        SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var asked = new List<string>();
        var environment = new SshEnvironment(
            name => name == "HOME" ? sshd.Home : name == "USER" ? System.Environment.UserName : null, () => [], Path.Combine(sshd.Home, "etc"))
        {
            LookupHostName = (name, _) =>
            {
                asked.Add(name);
                return new(name == "box.test.invalid." ? "localhost" : null);
            },
        };

        Assert.Equal("ok", await RunAsync(environment, "printf ok"));
        Assert.Equal(["box.test.invalid."], asked);
    }

    [Fact]
    public async Task TheSystemResolverReportsNamesAndSaysWhenThereIsNone()
    {
        Assert.NotNull(await SshConfig.LookupHostNameAsync("localhost"));
        Assert.Null(await SshConfig.LookupHostNameAsync("nothing.invalid."));
    }

    [Fact]
    public async Task AKnownHostsCommandVouchesForAHostAndIsToldWhatItIsAskedFor()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        File.Delete(sshd.KnownHosts);
        string calls = Path.Combine(sshd.Directory, "calls");
        // What a shell would act on reaches the program as it is written: no shell runs it.
        string command = Script(sshd, "known", $"echo \"$@\" >> {calls}\necho '[127.0.0.1]:{sshd.Port} {HostKey(sshd)}'");
        Configure(sshd, $"KnownHostsCommand {command} %I %H %t ; `id` \"a b\"");
        SshEnvironment environment = Environment(sshd);

        Assert.Equal("ok", await RunAsync(environment, "printf ok"));

        string name = $"[127.0.0.1]:{sshd.Port}";
        Assert.Equal(
            [$"ORDER {name} NONE ; `id` a b", $"HOSTNAME {name} ssh-ed25519 ; `id` a b"], File.ReadAllLines(calls));
        Assert.False(File.Exists(sshd.KnownHosts));
    }

    [Theory]
    [InlineData("exit 3", "status 3")]
    [InlineData("sleep 60", "did not finish")]
    [InlineData("head -c 5000000 /dev/zero", "wrote too much")]
    public async Task AKnownHostsCommandThatFailsHangsOrFloodsTrustsNothing(string body, string message)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string line = $"[127.0.0.1]:{sshd.Port} {HostKey(sshd)}\n";
        // It answers the question about the order, and prints the right key before it goes wrong.
        string command = Script(sshd, "known", $"[ \"$1\" = ORDER ] && exit 0\necho '{line.TrimEnd()}'\n{body}");
        Configure(sshd, $"KnownHostsCommand {command} %I", "StrictHostKeyChecking accept-new");
        var all = new Dictionary<string, string> { ["HOME"] = sshd.Home, ["USER"] = System.Environment.UserName };
        var environment = new SshEnvironment(all.GetValueOrDefault, () => all.Keys, Path.Combine(sshd.Home, "etc"))
        {
            KnownHostsCommandTimeout = TimeSpan.FromSeconds(2),
        };

        // With the key on file and without it: the connection ends, and nothing is written down.
        foreach (string file in new[] { line, "" })
        {
            File.WriteAllText(sshd.KnownHosts, file);
            SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(() => ConnectAsync(environment));
            Assert.Contains(message, error.Message, StringComparison.Ordinal);
            Assert.Equal(file, File.ReadAllText(sshd.KnownHosts));
        }
    }

    [Fact]
    public async Task AKnownHostsCommandsKeyForAnotherHostTrustsNothing()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        File.Delete(sshd.KnownHosts);
        string command = Script(
            sshd, "known", $"echo 'elsewhere {HostKey(sshd)}'\necho '[127.0.0.1]:{sshd.Port + 1} {HostKey(sshd)}'");
        Configure(sshd, $"KnownHostsCommand {command}", "StrictHostKeyChecking yes");

        await Assert.ThrowsAsync<SshHostKeyUnknownException>(() => ConnectAsync(Environment(sshd)));
        Assert.False(File.Exists(sshd.KnownHosts));
    }

    // Rotation asks that the user's file holds the server's key, with or without a command, as ssh does.
    [Theory]
    [InlineData(true, "yes", false, true)]
    [InlineData(false, "yes", false, false)]
    [InlineData(true, "no", false, false)]
    // With prompts to ask about an unknown key, another verifier does the recording.
    [InlineData(true, "yes", true, true)]
    [InlineData(true, "no", true, false)]
    [InlineData(false, "yes", true, false)]
    public async Task HostKeysRotateOnlyForAKeyInTheUsersFile(bool onFile, string update, bool prompts, bool learns)
    {
        string directory = Directory.CreateTempSubdirectory("onessh-rotate-").FullName;
        try
        {
            string second = Path.Combine(directory, "second");
            if (SshdFixture.OpenSsh is not null)
            {
                SshdFixture.KeyGen("-t", "ecdsa", "-N", "", "-C", "second test host key", "-f", second);
            }

            await using SshdFixture sshd = await SshdFixture.StartAsync($"HostKey {second}");
            string line = $"[127.0.0.1]:{sshd.Port} {HostKey(sshd)}";
            string command = Script(sshd, "known", onFile ? "exit 0" : $"echo '{line}'");
            File.WriteAllText(sshd.KnownHosts, onFile ? line + "\n" : "");
            Configure(sshd, $"KnownHostsCommand {command}", $"UpdateHostKeys {update}",
                $"UserKnownHostsFile {sshd.KnownHosts}", "HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256");
            SshEnvironment environment = Environment(sshd);
            if (prompts)
            {
                environment = environment.With(null, [], new SshPrompts
                {
                    ConfirmHostKey = (_, _) => new(false),
                    Passphrase = (_, _) => new((char[]?)null),
                    Password = (_, _, _) => new(Array.Empty<byte>()),
                    KeyboardInteractive = (_, _, _, _, _, _) => new(Array.Empty<byte[]>()),
                    Pin = (_, _, _) => new((char[]?)null),
                });
            }

            // Closing the connection waits for the update.
            Assert.Equal("ok", await RunAsync(environment, "printf ok"));

            string added = File.ReadAllText(second + ".pub").Split(' ')[1];
            Assert.Equal(learns, File.ReadAllText(sshd.KnownHosts).Contains(added, StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task ARevokedKeyFromAKnownHostsCommandIsRefused()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string command = Script(sshd, "known", $"echo '@revoked * {HostKey(sshd)}'");
        Configure(sshd, $"KnownHostsCommand {command}");

        SshHostKeyMismatchException error = await Assert.ThrowsAsync<SshHostKeyMismatchException>(() => ConnectAsync(Environment(sshd)));
        Assert.True(error.Revoked);
    }

    [Fact]
    public async Task ALocalCommandRunsOnceConnectedOnlyWhenPermitted()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string marker = Path.Combine(sshd.Directory, "ran");
        Configure(sshd, $"LocalCommand echo %n %r >> {marker}; exit 9");
        SshEnvironment environment = Environment(sshd);
        Assert.Equal("ok", await RunAsync(environment, "printf ok"));
        Assert.False(File.Exists(marker));

        Configure(sshd, $"LocalCommand echo %n %r >> {marker}; exit 9", "PermitLocalCommand yes");
        Assert.Equal("ok", await RunAsync(environment, "printf ok"));
        Assert.Equal($"box {System.Environment.UserName}\n", File.ReadAllText(marker));
    }

    [Fact]
    public async Task SessionTypeSaysWhatARunIs()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("Subsystem hello /bin/echo from-the-subsystem");
        SshEnvironment environment = Environment(sshd);

        Configure(sshd, "SessionType subsystem");
        Assert.Equal("from-the-subsystem\n", await RunAsync(environment, "hello"));
        await Assert.ThrowsAsync<SshConfigurationException>(() => ShellAsync(environment, ""));

        Configure(sshd, "SessionType none");
        await Assert.ThrowsAsync<SshConfigurationException>(() => RunAsync(environment, "true"));
        await Assert.ThrowsAsync<SshConfigurationException>(() => ShellAsync(environment, ""));
    }

    [Fact]
    public async Task ARemoteCommandIsTheShellAndRefusesAnotherCommand()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        Configure(sshd, "RemoteCommand echo as-%r; tty; cat");
        SshEnvironment environment = Environment(sshd);

        // A command gets no terminal unless asked, even from one (ssh RequestTTY auto).
        (int status, string output, _) = await ShellAsync(environment, "typed\n", inputIsTerminal: false);
        Assert.Equal(0, status);
        Assert.Equal($"as-{System.Environment.UserName}\nnot a tty\ntyped\n", output);

        SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(() => RunAsync(environment, "true"));
        Assert.Equal("remotecommand", error.Keyword);
    }

    [Fact]
    public async Task RequestTtyAndStdinNullApplyToShellsAndCommands()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        SshEnvironment environment = Environment(sshd);

        Configure(sshd, "RequestTTY force");
        Assert.Equal("/dev/pts", (await RunAsync(environment, "tty"))[..8]);

        Configure(sshd, "RemoteCommand tty", "RequestTTY yes");
        Assert.Contains("not a tty", (await ShellAsync(environment, "")).Output, StringComparison.Ordinal);
        Assert.Contains("/dev/pts", (await ShellAsync(environment, "", inputIsTerminal: true)).Output, StringComparison.Ordinal);

        // As ssh -n: nothing is read, and input that is not read is no terminal.
        foreach (string keyword in new[] { "StdinNull yes", "ForkAfterAuthentication yes" })
        {
            Configure(sshd, "RemoteCommand tty; cat; echo end", "RequestTTY yes", keyword);
            Assert.Equal("not a tty\nend\n", (await ShellAsync(environment, "typed\n", inputIsTerminal: true)).Output);
        }
    }

    [Fact]
    public async Task AnIdleChannelIsClosedAndTheConnectionGoesOn()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        Configure(sshd, "ChannelTimeout session=1");
        await using SshConnection connection = await ConnectAsync(Environment(sshd));

        SshChannelTimeoutException error = await Assert.ThrowsAsync<SshChannelTimeoutException>(
            () => connection.RunAsync("echo a; sleep 30").WaitAsync(Patience));
        Assert.Equal(("session", TimeSpan.FromSeconds(1)), (error.ChannelType, error.Idle));

        // Output, on either stream, starts the time again.
        SshResult result = await connection.RunAsync("for i in 1 2 3 4; do echo $i >&2; sleep 0.4; done").WaitAsync(Patience);
        Assert.Equal("1\n2\n3\n4\n", result.EnsureSuccess().StandardError);

        // Sending does too, after the session has sat for longer than a single gap would allow.
        await using SshSession session = await connection.ExecuteAsync("cat >/dev/null; echo done").WaitAsync(Patience);
        for (int i = 0; i < 5; i++)
        {
            await Task.Delay(400);
            await session.StandardInput.WriteAsync("x"u8.ToArray()).AsTask().WaitAsync(Patience);
        }

        await session.StandardInput.DisposeAsync();
        using var reader = new StreamReader(session.StandardOutput, Encoding.UTF8, leaveOpen: true);
        Assert.Equal("done\n", await reader.ReadToEndAsync().WaitAsync(Patience));
    }

    [Fact]
    public async Task BindInterfaceSendsFromThatInterface()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "The loopback interface is named lo on Linux.");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        Configure(sshd, "BindInterface lo");
        Assert.Equal("ok", await RunAsync(Environment(sshd), "printf ok"));

        Configure(sshd, "BindInterface onessh-none");
        SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(() => ConnectAsync(Environment(sshd)));
        Assert.Equal("bindinterface", error.Keyword);
    }
}
