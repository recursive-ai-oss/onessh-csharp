using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using RecursiveAI.OneSsh.Terminal;
using static RecursiveAI.OneSsh.Tests.Terminal.TerminalHarness;

namespace RecursiveAI.OneSsh.Tests.Terminal;

public class WindowsProcessTests
{
    private const string Why = "needs Windows";

    [Fact]
    public async Task CommandOnPipesKeepsStreamsAndStatusApart()
    {
        Assert.SkipWhen(Unix, Why);
        var (output, error, exit) = await RunAsync(Command("echo \"out\"& echo err>&2& exit 3"));
        Assert.Equal("\"out\"\r\n", output);
        Assert.Equal("err\r\n", error);
        Assert.Equal(new SshProcessExit(3, null, false), exit);
    }

    [Fact]
    public async Task InputReachesTheShellAndEndsIt()
    {
        Assert.SkipWhen(Unix, Why);
        var (output, _, exit) = await RunAsync(new SshProcessRequest(), "echo from-input\r\nexit 7\r\n"u8.ToArray());
        Assert.Contains("from-input", output, StringComparison.Ordinal);
        Assert.Equal(7u, exit.ExitStatus);
    }

    [Fact]
    public async Task OnlyTheGivenAndLogonEnvironmentReachTheProcess()
    {
        Assert.SkipWhen(Unix, Why);
        Environment.SetEnvironmentVariable("ONESSH_TEST_NOT_PASSED", "1");
        var request = Command("set & cd") with
        {
            Environment = new Dictionary<string, string> { ["GIVEN"] = "a b" },
            WorkingDirectory = Environment.SystemDirectory,
        };
        var (output, _, _) = await RunAsync(request);
        Assert.Contains("GIVEN=a b\r\n", output, StringComparison.Ordinal);
        Assert.Contains("SystemRoot=", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ONESSH_TEST_NOT_PASSED", output, StringComparison.Ordinal);
        Assert.Contains(Environment.SystemDirectory, output, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task TerminalCarriesAllTheOutputAndTheExitCode()
    {
        Assert.SkipWhen(Unix, Why);
        for (int run = 0; run < 5; run++)
        {
            var (output, error, exit) = await RunAsync(Command("(for /L %i in (1,1,500) do @echo line%i)& exit 5", Pty()));
            Assert.Contains("line500", output, StringComparison.Ordinal);
            Assert.Empty(error);
            Assert.Equal(5u, exit.ExitStatus);
        }
    }

    [Fact]
    public async Task TerminalResizesAndOnlyKillIsASignal()
    {
        Assert.SkipWhen(Unix, Why);
        await using ISshProcess process = await StartAsync(new SshProcessRequest { Terminal = Pty(90, 30) });
        var seen = new StringBuilder();
        await ReadUntilAsync(process.StandardOutput, ">", seen);
        Assert.True(process.Resize(new(101, 33)));
        await WriteAsync(process, "mode con\r");
        await ReadUntilAsync(process.StandardOutput, "101", seen);
        Assert.False(process.Signal("INT"));
        Assert.False(process.Signal("TERM"));
        Assert.False(process.Signal("HUP"));
        Task<string> rest = ReadToEndAsync(process.StandardOutput);
        Assert.True(process.Signal("KILL"));
        Assert.Equal(new SshProcessExit(null, "KILL", false), await process.WaitForExitAsync().WaitAsync(Patience));
        await rest;
    }

    [Fact]
    public async Task BackgroundChildDoesNotHoldTheSession()
    {
        Assert.SkipWhen(Unix, Why);
        foreach (var terminal in new[] { null, Pty() })
        {
            var clock = Stopwatch.StartNew();
            var (output, _, _) = await RunAsync(Command("start /b ping -n 60 127.0.0.1 & echo hi", terminal));
            Assert.Contains("hi", output, StringComparison.Ordinal);
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(12), clock.Elapsed.ToString());
        }
    }

    [Fact]
    public async Task AGracePeriodLongerThanATimerTakesIsNoError()
    {
        Assert.SkipWhen(Unix, Why);
        ISshProcess process = await StartAsync(Command("exit 0"), new() { HangupGracePeriod = TimeSpan.MaxValue });
        await process.DisposeAsync().AsTask().WaitAsync(Patience);
    }

    [Fact]
    public async Task DisposingEndsTheWholeTree()
    {
        Assert.SkipWhen(Unix, Why);
        const string Child = "powershell -NoProfile -Command \"$p = Start-Process ping -ArgumentList '-n','60','127.0.0.1' -NoNewWindow -PassThru "
            + "-RedirectStandardOutput nul.txt; Write-Output ('child ' + $p.Id + ' done'); Start-Sleep 60\"";
        foreach (var terminal in new[] { null, Pty() })
        {
            ISshProcess process = await StartAsync(
                Command(Child, terminal) with { WorkingDirectory = Path.GetTempPath() },
                new() { HangupGracePeriod = TimeSpan.FromMilliseconds(200) });
            string output = await ReadUntilAsync(process.StandardOutput, " done");
            int start = output.IndexOf("child ", StringComparison.Ordinal) + 6;
            int child = int.Parse(output[start..output.IndexOf(" done", start, StringComparison.Ordinal)], CultureInfo.InvariantCulture);
            await process.DisposeAsync().AsTask().WaitAsync(Patience);
            await WaitUntilGoneAsync(child);
            await WaitUntilGoneAsync(process.Id);
        }
    }

    [Fact]
    public async Task DisposingWithUnreadOutputReturns()
    {
        Assert.SkipWhen(Unix, Why);
        foreach (var terminal in new[] { null, Pty() })
        {
            ISshProcess process = await StartAsync(Command("for /L %i in (1,0,2) do @echo y", terminal));
            await Task.Delay(500);
            await process.DisposeAsync().AsTask().WaitAsync(Patience);
            await WaitUntilGoneAsync(process.Id);
        }
    }

    [Fact]
    public async Task ConsoleIsRawReportsResizesAndRestores()
    {
        Assert.SkipWhen(Unix, Why);
        var (host, probe, environment) = Probe();
        var request = Command($"chcp 437 >nul & \"{host}\" \"{probe}\" raw & chcp", Pty(90, 30)) with { Environment = environment };
        await using ISshProcess process = await StartAsync(request);
        var seen = new StringBuilder();
        await ReadUntilAsync(process.StandardOutput, "READY", seen);
        await WriteAsync(process, "\u0003");
        await ReadUntilAsync(process.StandardOutput, "got 03", seen);
        Assert.True(process.Resize(new(100, 31)));
        await ReadUntilAsync(process.StandardOutput, "size 100x31", seen);
        await WriteAsync(process, "q");
        await ReadUntilAsync(process.StandardOutput, "437", seen);
    }

    [Theory]
    [InlineData("throw")]
    [InlineData("exit")]
    [InlineData("cancel")]
    public async Task RawModeIsRestoredHoweverTheProgramEnds(string mode)
    {
        Assert.SkipWhen(Unix, Why);
        var (host, probe, environment) = Probe();
        string run = $"\"{host}\" \"{probe}\" ";
        var request = Command($"chcp 437 >nul & {run}state & {run}{mode} & {run}state", Pty(120, 30)) with { Environment = environment };
        var (output, _, _) = await RunAsync(request);
        string[] states = Regex.Matches(output, @"state \d+ \d+ \d+ \d+ end").Select(m => m.Value).ToArray();
        Assert.True(states.Length == (mode == "cancel" ? 3 : 2), output);
        Assert.Single(states.Distinct());
    }

    [Fact]
    public async Task RedirectedConsoleIsReported()
    {
        Assert.SkipWhen(Unix, Why);
        var (host, probe, environment) = Probe();
        var (output, _, _) = await RunAsync(Command($"\"{host}\" \"{probe}\" info <nul") with { Environment = environment });
        Assert.Contains("in=False out=False size=x pty=none raw=False", output, StringComparison.Ordinal);
    }
}
