using System.Text;
using System.Threading;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal;
using RecursiveAI.OneSsh.Tests.Terminal;

namespace OneSsh.Tests.Server;

public class SessionEventTests
{
    private static SshSessionContext Context() => new()
    {
        Principal = new SshPrincipal("alice"),
        UserName = "alice",
        Kind = SshSessionKind.Shell,
        StandardInput = Stream.Null,
        StandardOutput = Stream.Null,
        StandardError = Stream.Null,
    };

    [Fact]
    public void WhatArrivesBeforeAHandlerSubscribesIsKeptUpToABound()
    {
        SshSessionContext context = Context();
        for (int i = 0; i < 20; i++)
        {
            context.OnSignal("S" + i);
        }

        context.OnWindowChanged(new WindowChangeRequest(90, 20, 0, 0));
        context.OnWindowChanged(new WindowChangeRequest(100, 30, 0, 0));

        var signals = new List<string>();
        var sizes = new List<uint>();
        context.SignalReceived += signals.Add;
        context.WindowChanged += size => sizes.Add(size.Columns);
        context.OnSignal("LATER");

        Assert.Equal([.. Enumerable.Range(0, 16).Select(i => "S" + i), "LATER"], signals);
        Assert.Equal([100u], sizes);
    }

    [Theory]
    [InlineData("")]
    [InlineData("TE RM")]
    [InlineData("TERM\n")]
    public void AnExitSignalNameIsChecked(string name) => Assert.Throws<ArgumentException>(() => Context().ReportExitSignal(name));
}

/// <summary>Real processes served to a real <c>ssh</c>, and to our own client where <c>ssh</c> has no way to ask.</summary>
[Collection(nameof(ServerProcessTests))]
[CollectionDefinition(nameof(ServerProcessTests), DisableParallelization = true)]
public sealed class ServerProcessTests : IDisposable
{
    private static readonly SshSessionPolicy Full = new()
    {
        AllowExec = true,
        AllowShell = true,
        AllowPty = true,
        AcceptEnvironment = ["*"],
    };

    private readonly SshRig _rig = new();

    public void Dispose() => _rig.Dispose();

    private Task<SshServerListener> Listen(SshSessionPolicy? policy = null) =>
        SshRig.ListenAsync(_rig.Settings(policy ?? Full).WithProcesses(new SshProcessBackend(new SshProcessBackendOptions { Shell = "/bin/sh" })));

    // Gone, or a zombie, which something else will reap.
    private static bool Gone(int process)
    {
        try
        {
            string stat = File.ReadAllText($"/proc/{process}/stat");
            return stat[(stat.LastIndexOf(')') + 2)..].StartsWith('Z');
        }
        catch (IOException)
        {
            return true;
        }
    }

    [Fact]
    public async Task ACommandGetsTheServersVariablesAndTheClientReplacesNone()
    {
        await using SshServerListener listener = await Listen(Full with { Environment = Full.Environment.Add("SITE", "here") });
        int port = listener.LocalEndPoint.Port;
        SshRig.Ran ran = await _rig.RunAsync(
            port,
            ["-o", "SetEnv=FOO=bar SITE=there SSH_CONNECTION=forged SSH_CLIENT=forged SSH_ORIGINAL_COMMAND=forged HOME=/nowhere"],
            "printf '%s|' \"$SSH_CONNECTION\" \"$SSH_CLIENT\" \"${SSH_ORIGINAL_COMMAND-unset}\" \"$HOME\" \"$FOO\" \"$SITE\"; exit 3");

        Assert.True(ran.Code == 3, ran.Log);
        string[] values = ran.Output.Split('|');
        Assert.Matches($"^127\\.0\\.0\\.1 [0-9]+ 127\\.0\\.0\\.1 {port}$", values[0]);
        Assert.Matches($"^127\\.0\\.0\\.1 [0-9]+ {port}$", values[1]);
        Assert.Equal("unset", values[2]);
        Assert.NotEqual("/nowhere", values[3]);
        Assert.Equal("bar", values[4]);
        Assert.Equal("here", values[5]);
        await SshRig.Until(() => _rig.Audit.Events.OfType<SshProcessAudit>().Any(a => a.Ended && a.ExitStatus == 3), "the audit");
        Assert.Contains(_rig.Audit.Events.OfType<SshProcessAudit>(), a => !a.Ended && a.ProcessId > 0);
    }

    [Fact]
    public async Task AForcedCommandSeesWhatWasAsked()
    {
        await using SshServerListener listener = await Listen(Full with { ForcedCommand = "printf %s \"$SSH_ORIGINAL_COMMAND\"" });
        SshRig.Ran ran = await _rig.RunAsync(
            listener.LocalEndPoint.Port, ["-o", "SetEnv=SSH_ORIGINAL_COMMAND=forged"], "rm -rf nothing");
        Assert.True(ran.Output == "rm -rf nothing", ran.Output + ran.Log);
    }

    [Fact]
    public async Task ASignalThatEndsTheCommandIsReportedAsOne()
    {
        await using SshServerListener listener = await Listen();
        SshRig.Ran ran = await _rig.RunAsync(listener.LocalEndPoint.Port, [], "kill -TERM $$");
        Assert.Equal(255, ran.Code);
        Assert.Contains("rtype exit-signal", ran.Log);
        await SshRig.Until(() => _rig.Audit.Events.OfType<SshSessionAudit>().Any(a => a.ExitSignal == "TERM"), "the audit");
    }

    // ssh runs on a terminal of its own, so that resizing that one makes it send window-change.
    [Fact]
    public async Task AShellHasATerminalThatIsSizedResizedAndInterrupted()
    {
        await using SshServerListener listener = await Listen();
        string log = _rig.PathOf("tty.log");
        string command = SshRig.Ssh + " " + string.Join(' ', _rig.Arguments(listener.LocalEndPoint.Port, log, ["-tt"]).Select(a => $"'{a}'"));
        await using ISshProcess ssh = await TerminalHarness.StartAsync(TerminalHarness.Command(command, TerminalHarness.Pty(100, 30)));
        var seen = new StringBuilder();
        var buffer = new byte[4096];

        async Task Expect(string text)
        {
            while (!seen.ToString().Contains(text, StringComparison.Ordinal))
            {
                int read = await ssh.StandardOutput.ReadAsync(buffer).AsTask().WaitAsync(Servers.Patience);
                Assert.True(read > 0, $"ended before '{text}': {seen}");
                seen.Append(Encoding.UTF8.GetString(buffer, 0, read));
            }
        }

        ValueTask Type(string text) => ssh.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(text));

        await Type("echo size=$(stty size) on=$(tty)\n");
        await Expect("size=30 100 on=/dev/");
        Assert.True(ssh.Resize(new SshTerminalSize(120, 40)));
        await Type("sleep 0.5; echo size=$(stty size)\n");
        await Expect("size=40 120");

        await Type("sh -c 'echo wait\"\"ing; exec sleep 100'\n");
        await Expect("waiting");
        await Type("\u0003");
        await Type("echo back=$?\n");
        await Expect("back=130");
        await Type("exit 5\n");
        SshProcessExit exit = await ssh.WaitForExitAsync().WaitAsync(Servers.Patience);
        Assert.Equal(5u, exit.ExitStatus);
    }

    [Theory]
    [InlineData("USR1")]
    [InlineData("KILL")]
    public async Task ASignalTheClientSendsReachesTheProcess(string signal)
    {
        await using SshServerListener listener = await Listen();
        await using SshConnection connection = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        await using SshSession session = await connection.ExecuteAsync("trap 'echo caught; exit 4' USR1; echo ready; while :; do sleep 0.1; done");
        var output = new StreamReader(session.StandardOutput);
        Assert.Equal("ready", await output.ReadLineAsync().WaitAsync(Servers.Patience));
        await session.SignalAsync(signal);
        string rest = await output.ReadToEndAsync().WaitAsync(Servers.Patience);
        SshExit exit = await session.WaitForExitAsync().WaitAsync(Servers.Patience);
        if (signal == "USR1")
        {
            Assert.Equal(("caught\n", (int?)4, (string?)null), (rest, exit.Status, exit.Signal));
        }
        else
        {
            Assert.Equal("KILL", exit.Signal);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALostClientEndsWhatItsSessionStarted(bool terminal)
    {
        await using SshServerListener listener = await Listen();
        string pids = _rig.PathOf("pids");
        SshRig.Client client = _rig.Start(
            listener.LocalEndPoint.Port, terminal ? ["-tt"] : [],
            $"sleep 300 & echo $! > {pids}; echo $$ >> {pids}; sleep 300");
        await SshRig.Until(() => File.Exists(pids) && File.ReadAllLines(pids).Length == 2, "the command");
        int[] processes = [.. File.ReadAllLines(pids).Select(int.Parse)];
        client.Process.Kill();
        await SshRig.Until(() => processes.All(Gone), "the processes to end");
        await SshRig.Until(() => _rig.Audit.Events.OfType<SshProcessAudit>().Any(a => a.Ended), "the audit");
    }

    [Fact]
    public async Task ManySessionsInARowLeaveNothingBehind()
    {
        await using SshServerListener listener = await Listen();
        await using SshConnection connection = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        var processes = new List<int>();

        async Task Run(int count)
        {
            for (int i = 0; i < count; i++)
            {
                SshResult result = await connection.RunAsync("echo $$").WaitAsync(Servers.Patience);
                processes.Add(int.Parse(result.StandardOutput.Trim(), System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        static int Descriptors() => Directory.GetFileSystemEntries("/proc/self/fd").Length;
        static int Threads()
        {
            using var self = System.Diagnostics.Process.GetCurrentProcess();
            return self.Threads.Count;
        }

        await Run(10);
        int descriptors = Descriptors();
        int threads = Threads();
        await Run(100);
        await SshRig.Until(() => processes.All(Gone) && Descriptors() <= descriptors + 10, "descriptors and processes to be released");
        Assert.InRange(Threads(), 0, threads + 25);
    }

    [Theory]
    [InlineData("shell", "shell request failed")]
    [InlineData("exec", "exec request failed")]
    [InlineData("pty", "PTY allocation request failed")]
    public async Task WithoutItsGrantNothingStarts(string without, string message)
    {
        SshSessionPolicy policy = without switch
        {
            "shell" => Full with { AllowShell = false },
            "exec" => Full with { AllowExec = false },
            _ => Full with { AllowPty = false },
        };
        await using SshServerListener listener = await Listen(policy);
        SshRig.Ran ran = await _rig.RunAsync(
            listener.LocalEndPoint.Port, without == "pty" ? ["-tt"] : [], without == "shell" ? [] : ["tty"]);
        Assert.Contains(message, ran.Log + ran.Error);
        // ssh gives up on a terminal it asked for with -tt and was refused; a shell or command refused starts no process.
        Assert.Equal(255, ran.Code);
        if (without != "pty")
        {
            Assert.Empty(_rig.Audit.Events.OfType<SshProcessAudit>());
        }
    }
}
