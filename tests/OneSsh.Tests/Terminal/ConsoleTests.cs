using System.Text;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;
using static RecursiveAI.OneSsh.Tests.Terminal.TerminalHarness;

namespace RecursiveAI.OneSsh.Tests.Terminal;

/// <summary>Runs the probe program on a pseudo-terminal, where it has a console of its own.</summary>
public class ConsoleTests
{
    private static SshProcessRequest UnderShell(string script, PtyRequest? terminal = null)
    {
        var (host, probe, environment) = Probe();
        return Command(script.Replace("PROBE", $"'{host}' '{probe}'", StringComparison.Ordinal), terminal ?? Pty(90, 30))
            with { Environment = environment };
    }

    // The settings before and after the probe, which must be the same however it ended.
    // The macOS kernel sets PENDIN (0x20000000 in lflag) itself when line editing comes back on, so it is left out.
    private const string Compare = "s() { stty -g | sed 's/lflag=200*/lflag=/'; }; a=$(s); PROBE MODE; b=$(s); "
        + "[ \"$a\" = \"$b\" ] && echo restored || echo \"changed $a $b\"";

    [Fact]
    public async Task TheStreamsOfADisposedConsoleThrow()
    {
        Assert.SkipWhen(OperatingSystem.IsBrowser(), "needs a console type");
        var console = new SshConsole(new ClientShellTests.RedirectedConsole("typed"));
        Stream input = console.Input, output = console.Output, error = console.Error;
        output.Write("a"u8);
        console.Dispose();
        Assert.Throws<ObjectDisposedException>(() => output.Write("b"u8));
        Assert.Throws<ObjectDisposedException>(() => error.Write("b"u8));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await error.WriteAsync("b"u8.ToArray()));
        Assert.Throws<ObjectDisposedException>(() => input.ReadByte());
        Assert.Throws<ObjectDisposedException>(() => console.Input.ReadByte());
    }

    [Fact]
    public async Task RedirectionIsReportedNotFailedOn()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        var (output, _, _) = await RunAsync(UnderShell("PROBE info </dev/null | cat"));
        Assert.Contains("in=False out=False size=x pty=none raw=False", output, StringComparison.Ordinal);
        (output, _, _) = await RunAsync(UnderShell("PROBE info"));
        Assert.Contains("in=True out=True size=90x30 pty=yes raw=True", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RawModeReadsKeysReportsResizesAndRestores()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        await using ISshProcess process = await StartAsync(UnderShell(Compare.Replace("MODE", "raw", StringComparison.Ordinal)));
        var seen = new StringBuilder();
        await ReadUntilAsync(process.StandardOutput, "READY", seen);

        // No newline is needed, and Ctrl+C is a byte.
        await WriteAsync(process, "\u0003");
        await ReadUntilAsync(process.StandardOutput, "got 03", seen);
        Assert.True(process.Resize(new(100, 31)));
        await ReadUntilAsync(process.StandardOutput, "size 100x31", seen);
        await WriteAsync(process, "q");
        await ReadUntilAsync(process.StandardOutput, "restored", seen);
    }

    [Theory]
    [InlineData("throw")]
    [InlineData("exit")]
    public async Task RawModeIsRestoredWhenTheProgramDies(string mode)
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        var (output, _, _) = await RunAsync(UnderShell(Compare.Replace("MODE", mode, StringComparison.Ordinal)));
        Assert.Contains("restored", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RawModeIsRestoredOnCancellation()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        var (output, _, _) = await RunAsync(UnderShell("PROBE cancel"));
        string[] settings = output.Split([' ', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains("icanon", settings);
        Assert.Contains("echo", settings);
    }

    [Theory]
    [InlineData("TERM")]
    [InlineData("INT")]
    [InlineData("HUP")]
    public async Task RawModeIsRestoredOnASignal(string signal)
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");

        // The shell catches the signal and carries on; the probe starts with it at its default.
        await using ISshProcess process = await StartAsync(UnderShell($"trap : {signal}; " + Compare.Replace("MODE", "raw", StringComparison.Ordinal)));
        var seen = new StringBuilder();
        await ReadUntilAsync(process.StandardOutput, "READY", seen);
        Assert.True(process.Signal(signal));
        await ReadUntilAsync(process.StandardOutput, "restored", seen);
    }

    [Fact]
    public async Task ConsoleModesAreThoseOfTheTerminalBeforeRawMode()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        var terminal = Pty(90, 30, new(1, 1), new(4, 255), new(42, 1), new(53, 0), new(72, 0));
        var (output, _, _) = await RunAsync(UnderShell("PROBE modes", terminal));
        Assert.Contains("same=True", output, StringComparison.Ordinal);
        string hex = output[(output.IndexOf("modes=", StringComparison.Ordinal) + 6)..].Trim();
        var modes = SshTerminalModes.Parse(Convert.FromHexString(hex)).ToDictionary(m => m.OpCode, m => m.Value);
        Assert.Equal(1u, modes[1]);
        Assert.Equal(255u, modes[4]);
        Assert.Equal(1u, modes[42]);
        Assert.Equal(0u, modes[53]);
        Assert.Equal(1u, modes[51]);
        Assert.Equal(0u, modes[72]);
        Assert.True(modes[129] >= 9600, modes[129].ToString());
    }
}
