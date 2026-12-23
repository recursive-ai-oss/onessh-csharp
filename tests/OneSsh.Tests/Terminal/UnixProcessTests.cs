using System.Diagnostics;
using System.Globalization;
using System.Text;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;
using static RecursiveAI.OneSsh.Tests.Terminal.TerminalHarness;

namespace RecursiveAI.OneSsh.Tests.Terminal;

public class UnixProcessTests
{
    private const string Why = "needs Linux or macOS";

    [Fact]
    public async Task CommandOnPipesKeepsStreamsAndStatusApart()
    {
        Assert.SkipUnless(Unix, Why);
        var (output, error, exit) = await RunAsync(Command("echo out; echo err >&2; exit 3"));
        Assert.Equal("out\n", output);
        Assert.Equal("err\n", error);
        Assert.Equal(new SshProcessExit(3, null, false), exit);
    }

    [Fact]
    public async Task EndOfInputReachesAProcessOnPipes()
    {
        Assert.SkipUnless(Unix, Why);
        var (output, _, exit) = await RunAsync(Command("cat"), "a\nb\n"u8.ToArray());
        Assert.Equal("a\nb\n", output);
        Assert.Equal(0u, exit.ExitStatus);
    }

    [Fact]
    public async Task WithoutACommandTheShellIsALoginShell()
    {
        Assert.SkipUnless(Unix, Why);
        var (output, _, _) = await RunAsync(new SshProcessRequest(), "echo \"$0\"\n"u8.ToArray());
        Assert.Equal("-sh\n", output);
    }

    [Fact]
    public async Task OnlyTheGivenEnvironmentAndDirectoryReachTheProcess()
    {
        Assert.SkipUnless(Unix, Why);
        Environment.SetEnvironmentVariable("ONESSH_TEST_NOT_PASSED", "1");
        var request = Command("env; pwd") with
        {
            Environment = new Dictionary<string, string> { ["GIVEN"] = "a b=c" },
            WorkingDirectory = "/usr",
        };
        var (output, _, _) = await RunAsync(request);
        string[] lines = output.Split('\n');
        Assert.Contains("GIVEN=a b=c", lines);
        Assert.Contains(lines, l => l.StartsWith("HOME=", StringComparison.Ordinal));
        Assert.DoesNotContain("ONESSH_TEST_NOT_PASSED", output, StringComparison.Ordinal);
        Assert.Contains("/usr", lines);
    }

    [Fact]
    public async Task ProblemsStartingAreReported()
    {
        Assert.SkipUnless(Unix, Why);
        await Assert.ThrowsAsync<IOException>(async () => await StartAsync(new SshProcessRequest(), new() { Shell = "/nonexistent/shell" }));
        await Assert.ThrowsAsync<IOException>(async () => await StartAsync(new SshProcessRequest { WorkingDirectory = "/nonexistent" }));
        await Assert.ThrowsAsync<ArgumentException>(async () => await StartAsync(Command("a\0b")));
    }

    [Fact]
    public async Task NoDescriptorOfThisProcessIsInherited()
    {
        Assert.SkipUnless(Unix, Why);
        string path = Path.GetTempFileName();
        using var inheritable = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Inheritable);
        foreach (PtyRequest? terminal in new[] { null, Pty() })
        {
            // Only builtins, so that nothing opens a descriptor of its own while looking.
            var (output, _, _) = await RunAsync(Command(
                "i=3; while [ $i -lt 256 ]; do [ -e /dev/fd/$i ] && echo open $i; i=$((i+1)); done; echo end", terminal));
            Assert.Equal("end", output.Trim());
        }

        File.Delete(path);
    }

    [Fact]
    public async Task TerminalHasTheRequestedSizeAndFollowsResizes()
    {
        Assert.SkipUnless(Unix, Why);
        await using ISshProcess process = await StartAsync(Command(
            "test -t 0 -a -t 1 -a -t 2 && : </dev/tty && echo ctty $TERM; stty size; read x; stty size", Pty(101, 33)));
        Assert.True(process.HasTerminal);
        var seen = new StringBuilder();
        await ReadUntilAsync(process.StandardOutput, "33 101", seen);
        Assert.Contains("ctty xterm", seen.ToString(), StringComparison.Ordinal);
        Assert.True(process.Resize(new(120, 40)));
        await WriteAsync(process, "\n");
        await ReadUntilAsync(process.StandardOutput, "40 120", seen);
        Assert.Equal(0u, (await process.WaitForExitAsync().WaitAsync(Patience)).ExitStatus);
    }

    [Fact]
    public async Task TerminalModesAreApplied()
    {
        Assert.SkipUnless(Unix, Why);
        var modes = new SshTerminalMode[]
        {
            new(1, 1), new(3, 8), new(4, 255), new(42, 1), new(53, 0), new(51, 1), new(36, 0), new(38, 0), new(72, 0), new(128, 9600), new(129, 9600),
        };
        var (output, _, _) = await RunAsync(Command("stty -a", Pty(80, 24, modes)));
        string[] settings = output.Split([' ', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string expected in new[] { "-echo", "icanon", "-icrnl", "-ixon", "-onlcr", "iutf8", "9600" })
        {
            Assert.Contains(expected, settings);
        }

        Assert.Contains("intr = ^A", output, StringComparison.Ordinal);
        Assert.Contains("erase = ^H", output, StringComparison.Ordinal);
        Assert.Contains("kill = <undef>", output, StringComparison.Ordinal);

        // The other way round, so that a default cannot pass for an applied mode.
        (output, _, _) = await RunAsync(Command("stty -a", Pty(80, 24, new(42, 0), new(53, 1), new(36, 1), new(90, 1), new(92, 1))));
        settings = output.Split([' ', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string expected in new[] { "-iutf8", "echo", "icrnl" })
        {
            Assert.Contains(expected, settings);
        }
    }

    [Theory]
    [InlineData("INT")]
    [InlineData("TERM")]
    [InlineData("HUP")]
    [InlineData("USR1")]
    [InlineData("USR2")]
    public async Task SignalsArriveByName(string name)
    {
        Assert.SkipUnless(Unix, Why);
        foreach (PtyRequest? terminal in new[] { null, Pty() })
        {
            await using ISshProcess process = await StartAsync(Command($"trap 'exit 7' {name}; echo ready; while :; do sleep 0.05; done", terminal));
            await ReadUntilAsync(process.StandardOutput, "ready");
            Assert.True(process.Signal(name));
            Assert.Equal(7u, (await process.WaitForExitAsync().WaitAsync(Patience)).ExitStatus);
        }
    }

    [Fact]
    public async Task SignalEndingTheProcessIsReportedAsTheExit()
    {
        Assert.SkipUnless(Unix, Why);
        await using ISshProcess process = await StartAsync(Command("echo ready; exec sleep 60"));
        await ReadUntilAsync(process.StandardOutput, "ready");
        Assert.False(process.Signal("NOPE"));
        Assert.False(process.Signal("BREAK"));
        Assert.True(process.Signal("KILL"));
        Assert.Equal(new SshProcessExit(null, "KILL", false), await process.WaitForExitAsync().WaitAsync(Patience));
    }

    [Fact]
    public async Task SignalGoesToTheForegroundGroup()
    {
        Assert.SkipUnless(Unix, Why);

        // With job control the sleep has its own group, in the foreground; the shell must survive to report it.
        await using ISshProcess process = await StartAsync(Command("set -m; sh -c 'echo ready; exec sleep 60'; echo status $?", Pty()));
        var seen = new StringBuilder();
        await ReadUntilAsync(process.StandardOutput, "ready", seen);
        await Task.Delay(100);
        Assert.True(process.Signal("TERM"));
        await ReadUntilAsync(process.StandardOutput, "status 143", seen);
    }

    [Fact]
    public async Task DisposingKillsWhatIgnoresHangupAndItsBackgroundChildren()
    {
        Assert.SkipUnless(Unix, Why);
        using Process unrelated = Process.Start("sleep", "60");
        try
        {
            foreach (PtyRequest? terminal in new[] { null, Pty() })
            {
                // set -m puts the background sleep in a group of its own, as an interactive shell would.
                ISshProcess process = await StartAsync(
                    Command("trap '' HUP; set -m; sleep 60 & echo $$ $! done; sleep 60", terminal),
                    new() { Shell = "/bin/sh", HangupGracePeriod = TimeSpan.FromMilliseconds(200) });
                string[] ids = (await ReadUntilAsync(process.StandardOutput, "done")).Split(' ');
                var clock = Stopwatch.StartNew();
                await process.DisposeAsync().AsTask().WaitAsync(Patience);
                Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), clock.Elapsed.ToString());
                await WaitUntilGoneAsync(int.Parse(ids[0], CultureInfo.InvariantCulture));
                await WaitUntilGoneAsync(int.Parse(ids[1], CultureInfo.InvariantCulture));
                Assert.False(unrelated.HasExited);
                Assert.False(process.Signal("KILL"));
                Assert.False(process.Resize(new(1, 1)));
            }
        }
        finally
        {
            unrelated.Kill();
        }
    }

    [Fact]
    public async Task WithoutKillingABackgroundCommandThatIgnoresHangupSurvives()
    {
        Assert.SkipUnless(Unix, Why);
        ISshProcess process = await StartAsync(
            Command("trap '' HUP; sleep 60 >/dev/null 2>&1 & echo $! done"), new() { Shell = "/bin/sh", KillRemainingProcesses = false });
        int background = int.Parse((await ReadUntilAsync(process.StandardOutput, "done")).Split(' ')[0], CultureInfo.InvariantCulture);
        await process.DisposeAsync();
        await Task.Delay(100);
        Assert.True(IsRunning(background));
        using var left = Process.GetProcessById(background);
        left.Kill();
    }

    [Fact]
    public async Task ProcessThatClosesItsOutputEarlyEndsTheOutputButNotTheProcess()
    {
        Assert.SkipUnless(Unix, Why);
        foreach (PtyRequest? terminal in new[] { null, Pty() })
        {
            await using ISshProcess process = await StartAsync(Command("echo $$; exec <&- >&- 2>&-; exec sleep 60", terminal));
            int pid = int.Parse((await ReadToEndAsync(process.StandardOutput)).Trim(), CultureInfo.InvariantCulture);
            Assert.False(process.WaitForExitAsync().IsCompleted);
            await process.DisposeAsync().AsTask().WaitAsync(Patience);
            await WaitUntilGoneAsync(pid);
        }
    }

    [Theory]
    [InlineData("sleep 60 & echo hi")]
    [InlineData("(while :; do echo y; sleep 0.05; done) & echo hi")]
    [InlineData("yes & echo hi")]
    public async Task BackgroundChildHoldingTheOutputDoesNotHoldTheSession(string command)
    {
        Assert.SkipUnless(Unix, Why);
        foreach (PtyRequest? terminal in new[] { null, Pty() })
        {
            var clock = Stopwatch.StartNew();
            var (output, _, exit) = await RunAsync(Command("trap '' HUP; " + command, terminal));
            Assert.Contains("hi", output, StringComparison.Ordinal);
            Assert.Equal(0u, exit.ExitStatus);
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), clock.Elapsed.ToString());
        }
    }

    [Fact]
    public async Task SlowReaderLosesNothingOfAProcessThatHasExited()
    {
        Assert.SkipUnless(Unix, Why);
        foreach (PtyRequest? terminal in new[] { null, Pty() })
        {
            await using ISshProcess process = await StartAsync(Command("head -c 300000 /dev/zero | tr '\\0' x", terminal));
            byte[] buffer = new byte[10_000];
            long total = 0;
            int read;
            while ((read = await process.StandardOutput.ReadAsync(buffer).AsTask().WaitAsync(Patience)) > 0)
            {
                total += read;
                await Task.Delay(100);
            }

            Assert.Equal(300_000, total);
        }
    }

    [Fact]
    public async Task DisposingWithUnreadOutputAndPendingInputReturns()
    {
        Assert.SkipUnless(Unix, Why);
        foreach (PtyRequest? terminal in new[] { null, Pty() })
        {
            ISshProcess process = await StartAsync(Command("yes", terminal));
            _ = process.StandardInput.WriteAsync(new byte[1024 * 1024]).AsTask();
            await Task.Delay(200);
            await process.DisposeAsync().AsTask().WaitAsync(Patience);
            await WaitUntilGoneAsync(process.Id);
        }
    }
}
