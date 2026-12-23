using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;
using static RecursiveAI.OneSsh.Tests.Terminal.TerminalHarness;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Shells and terminal sessions against <c>sshd</c>.</summary>
public class ClientShellTests
{
    // The terminal settings must be the same after the shell as before, however it ended.
    private const string Restores = "s() { stty -g | sed 's/lflag=200*/lflag=/'; }; a=$(s); PROBE; b=$(s); "
        + "[ \"$a\" = \"$b\" ] && echo restored || echo \"changed $a $b\"";

    private static SshProcessRequest OnTerminal(SshdFixture sshd, string script)
    {
        var (host, probe, environment) = Probe();
        string command = $"'{host}' '{probe}' shell {sshd.Port} '{Environment.UserName}' '{sshd.UserKey}' '{sshd.KnownHosts}'";
        return Command(script.Replace("PROBE", command, StringComparison.Ordinal), Pty(90, 30)) with { Environment = environment };
    }

    [Fact]
    public async Task ATerminalSessionHasItsSizeFollowsResizesReturnsItsStatusAndRestores()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using ISshProcess process = await StartAsync(OnTerminal(sshd, Restores));
        var seen = new StringBuilder();

        // The marker is split so that the echo of the command line is not mistaken for its output.
        await WriteAsync(process, "echo si''ze=$(stty size)\n");
        await ReadUntilAsync(process.StandardOutput, "size=30 90", seen);
        Assert.True(process.Resize(new(100, 31)));
        await WriteAsync(process, "sleep 0.5; echo ag''ain=$(stty size)\n");
        await ReadUntilAsync(process.StandardOutput, "again=31 100", seen);

        // Ctrl+C is for the remote side.
        await WriteAsync(process, "sleep 30\n");
        await Task.Delay(500);
        await WriteAsync(process, "\u0003");
        await WriteAsync(process, "exit 7\n");
        await ReadUntilAsync(process.StandardOutput, "restored", seen);
        Assert.Contains("status=7", seen.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ALostConnectionRestoresTheTerminalAndThrows()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using ISshProcess process = await StartAsync(OnTerminal(sshd, Restores));
        var seen = new StringBuilder();
        await WriteAsync(process, "echo re''ady\n");
        await ReadUntilAsync(process.StandardOutput, "ready", seen);

        sshd.Kill();

        await ReadUntilAsync(process.StandardOutput, "restored", seen);
        Assert.Contains("lost", seen.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithOutputRedirectedTheShellStillGetsATerminalOfTheInputsSize()
    {
        Assert.SkipUnless(Unix, "needs Linux or macOS");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using ISshProcess process = await StartAsync(OnTerminal(sshd, "PROBE | cat"));
        var seen = new StringBuilder();

        await WriteAsync(process, "echo si''ze=$(stty size)\n");
        await ReadUntilAsync(process.StandardOutput, "size=30 90", seen);
        await WriteAsync(process, "exit 0\n");
        await ReadUntilAsync(process.StandardOutput, "status=0", seen);
    }

    [Theory]
    [InlineData("cat; echo oops >&2; exit 3\n", 3, "oops")]
    [InlineData("kill -TERM $$\n", 255, "")]
    public async Task WithInputRedirectedTheShellReadsItToTheEndOverPlainStreams(string script, int status, string error)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        using var device = new RedirectedConsole(script);
        using var console = new SshConsole(device);

        int result = await ClientShell.RunAsync(connection, console, default).WaitAsync(Patience);

        Assert.Equal(status, result);
        Assert.Contains(error, device.ErrorText, StringComparison.Ordinal);
        Assert.False(device.Raw);
    }

    [Fact]
    public async Task AllOfALargeOutputIsWrittenBeforeTheStatusReturns()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        using var device = new RedirectedConsole("head -c 5000000 /dev/zero; exit 2\n");
        using var console = new SshConsole(device);

        Assert.Equal(2, await ClientShell.RunAsync(connection, console, default).WaitAsync(Patience));
        Assert.Equal(5_000_000, device.OutputLength);
    }

    [Fact]
    public async Task AServerThatRefusesATerminalGivesAShellWithoutOne()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("PermitTTY no");
        await using SshConnection connection = await sshd.ConnectAsync();
        using var device = new RedirectedConsole("exit 4\n", inputIsTerminal: true);
        using var console = new SshConsole(device);

        Assert.Equal(4, await ClientShell.RunAsync(connection, console, default).WaitAsync(Patience));
        Assert.Contains("refused a pseudo-terminal", device.ErrorText, StringComparison.Ordinal);
        Assert.False(device.Raw);
        await Assert.ThrowsAsync<SshRequestRefusedException>(
            () => connection.OpenShellAsync(new PtyRequest("xterm", 80, 24, 0, 0, SshTerminalModes.Encode([]))));
    }

    [Fact]
    public async Task CancellingAShellRestoresTheConsole()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        using var device = new RedirectedConsole("sleep 30\n", inputIsTerminal: true);
        using var console = new SshConsole(device);
        using var cancel = new CancellationTokenSource();

        Task<int> shell = ClientShell.RunAsync(connection, console, cancel.Token);
        using var limit = new CancellationTokenSource(Patience);
        while (!device.Raw)
        {
            await Task.Delay(10, limit.Token);
        }

        await cancel.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => shell.WaitAsync(Patience));
        Assert.False(device.Raw);
    }

    [Fact]
    public async Task ABreakTheServerWillNotPerformThrows()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        await using SshSession session = await connection.ExecuteAsync("sleep 5").WaitAsync(Patience);

        await Assert.ThrowsAsync<SshRequestRefusedException>(() => session.BreakAsync().WaitAsync(Patience));
    }

    [Fact]
    public async Task ACommandOnATerminalTakesResizesSignalsAndBreak()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        var command = new SshCommand("trap 'echo got-int; exit 9' INT; stty size; echo waiting; while :; do sleep 0.1; done")
        {
            Terminal = new PtyRequest("xterm", 70, 20, 0, 0, SshTerminalModes.Encode([])),
        };
        await using SshSession session = await connection.ExecuteAsync(command).WaitAsync(Patience);
        var seen = new StringBuilder();
        await ReadUntilAsync(session.StandardOutput, "waiting", seen);
        Assert.Contains("20 70", seen.ToString(), StringComparison.Ordinal);

        await session.BreakAsync(TimeSpan.FromMilliseconds(500)).WaitAsync(Patience);
        await session.ResizeAsync(71, 21).WaitAsync(Patience);
        await session.SignalAsync("INT").WaitAsync(Patience);

        await ReadUntilAsync(session.StandardOutput, "got-int", seen);
        Assert.Equal(9, (await session.WaitForExitAsync().WaitAsync(Patience)).Status);
    }

    private static async Task WriteAsync(ISshProcess process, string text)
    {
        await process.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(text));
        await process.StandardInput.FlushAsync();
    }

    internal sealed class RedirectedConsole(string input, bool inputIsTerminal = false) : IConsoleDevice
    {
        private readonly MemoryStream _output = new();
        private readonly MemoryStream _error = new();

        public bool Raw { get; private set; }

        public long OutputLength => _output.Length;

        public string OutputText => Encoding.UTF8.GetString(_output.ToArray());

        public string ErrorText => Encoding.UTF8.GetString(_error.ToArray());

        public bool IsInputTerminal => inputIsTerminal;

        public bool IsOutputTerminal => false;

        public Stream Input { get; } = new MemoryStream(Encoding.UTF8.GetBytes(input));

        public Stream Output => _output;

        public Stream Error => _error;

        public SshTerminalSize? GetSize() => inputIsTerminal ? new SshTerminalSize(80, 24) : null;

        public IReadOnlyList<SshTerminalMode> Modes() => [];

        public bool EnterRaw() => Raw = inputIsTerminal;

        public void Restore() => Raw = false;

        public void StopInput()
        {
        }

        public void Dispose()
        {
        }
    }
}
