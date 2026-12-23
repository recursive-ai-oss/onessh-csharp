using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Tests.Terminal;

/// <summary>Starts processes and reads what they print, never waiting without a limit.</summary>
internal static class TerminalHarness
{
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    public static bool Unix => !OperatingSystem.IsWindows();

    public static PtyRequest Pty(uint columns = 80, uint rows = 24, params SshTerminalMode[] modes) =>
        new("xterm", columns, rows, 0, 0, SshTerminalModes.Encode(modes));

    public static SshProcessRequest Command(string command, PtyRequest? terminal = null) =>
        new() { Command = Encoding.UTF8.GetBytes(command), Terminal = terminal };

    public static ValueTask<ISshProcess> StartAsync(SshProcessRequest request, SshProcessBackendOptions? options = null) =>
        new SshProcessBackend(options ?? new SshProcessBackendOptions { Shell = Unix ? "/bin/sh" : null }).StartAsync(request);

    public static async Task<(string Output, string Error, SshProcessExit Exit)> RunAsync(SshProcessRequest request, byte[]? input = null)
    {
        await using ISshProcess process = await StartAsync(request);
        var output = new MemoryStream();
        var error = new MemoryStream();
        SshProcessExit exit = await process.CopyStreamsAsync(new MemoryStream(input ?? []), output, error).WaitAsync(Patience);
        return (Encoding.UTF8.GetString(output.ToArray()), Encoding.UTF8.GetString(error.ToArray()), exit);
    }

    public static async Task<string> ReadToEndAsync(Stream stream)
    {
        var output = new MemoryStream();
        await stream.CopyToAsync(output).WaitAsync(Patience);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    /// <summary>Reads until <paramref name="marker"/> has been seen, adding to what <paramref name="seen"/> already holds.</summary>
    public static async Task<string> ReadUntilAsync(Stream stream, string marker, StringBuilder? seen = null)
    {
        seen ??= new StringBuilder();
        byte[] buffer = new byte[4096];
        using var limit = new CancellationTokenSource(Patience);
        try
        {
            while (!seen.ToString().Contains(marker, StringComparison.Ordinal))
            {
                int read = await stream.ReadAsync(buffer, limit.Token);
                if (read == 0)
                {
                    throw new EndOfStreamException($"'{marker}' never came; got: {seen}");
                }

                seen.Append(Encoding.UTF8.GetString(buffer, 0, read));
            }
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException($"'{marker}' never came; got: {seen}");
        }

        return seen.ToString();
    }

    public static Task WriteAsync(ISshProcess process, string text) =>
        process.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(text)).AsTask().WaitAsync(Patience);

    public static bool IsRunning(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited && !(OperatingSystem.IsLinux() && File.ReadAllText($"/proc/{pid}/stat").Contains(") Z ", StringComparison.Ordinal));
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException)
        {
            return false;
        }
    }

    public static async Task WaitUntilGoneAsync(int pid)
    {
        var clock = Stopwatch.StartNew();
        while (IsRunning(pid))
        {
            Assert.True(clock.Elapsed < Patience, $"process {pid} is still running");
            await Task.Delay(20);
        }
    }

    /// <summary>The <c>dotnet</c> host running these tests, to run the console probe with.</summary>
    public static (string Host, string Probe, Dictionary<string, string> Environment) Probe()
    {
        string root = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));
        string host = Path.Combine(root, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        string probe = Path.Combine(AppContext.BaseDirectory, "RecursiveAI.OneSsh.ConsoleProbe.dll");
        if (!File.Exists(probe))
        {
            probe = Path.Combine(AppContext.BaseDirectory, "OneSsh.ConsoleProbe.dll");
        }

        return (host, probe, new() { ["DOTNET_ROOT"] = root, ["DOTNET_NOLOGO"] = "1" });
    }
}
