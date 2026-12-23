using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Terminal;

string mode = args.Length > 0 ? args[0] : "info";
using var console = SshConsole.Open();

void Say(string line)
{
    console.Output.Write(Encoding.UTF8.GetBytes(line + "\r\n"));
}

if (mode == "info")
{
    Say($"in={console.IsInputTerminal} out={console.IsOutputTerminal} size={console.Size?.Columns}x{console.Size?.Rows} "
        + $"pty={(console.CreatePtyRequest("probe") is null ? "none" : "yes")} raw={console.EnterRawMode()}");
    return 0;
}

if (mode == "modes")
{
    var before = console.CreatePtyRequest("probe")!;
    console.EnterRawMode();
    var after = console.CreatePtyRequest("probe")!;
    console.Restore();
    Say($"same={before.Modes.Span.SequenceEqual(after.Modes.Span)} modes={Convert.ToHexString(before.Modes.Span)}");
    return 0;
}

if (mode == "state" && OperatingSystem.IsWindows())
{
    Say(RecursiveAI.OneSsh.Terminal.Windows.WindowsConsole.State());
    return 0;
}

if (mode == "shell")
{
    // shell PORT USER KEY KNOWN_HOSTS: the whole client shell on this console, then what it returned.
    using var key = SshKeyFile.Read(File.ReadAllBytes(args[3]));
    await using SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
    {
        Host = "127.0.0.1",
        Port = int.Parse(args[1], System.Globalization.CultureInfo.InvariantCulture),
        UserName = args[2],
        Credentials = [SshCredential.Key(key)],
        HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(args[4]),
    });
    try
    {
        int status = await connection.ShellAsync();
        Console.Error.Write($"status={status}\r\n");
    }
    catch (RecursiveAI.OneSsh.SshDisconnectedException)
    {
        Console.Error.Write("lost\r\n");
    }

    return 0;
}

using var cancel = new CancellationTokenSource();
if (!console.EnterRawMode(cancel.Token))
{
    return 2;
}

if (mode == "throw")
{
    throw new InvalidOperationException("probe failure");
}

if (mode == "cancel")
{
    cancel.Cancel();
    Say("cancelled");

    // Look before disposing, so only the cancellation can have restored the terminal.
    if (OperatingSystem.IsWindows())
    {
        Say(RecursiveAI.OneSsh.Terminal.Windows.WindowsConsole.State());
    }
    else
    {
        Stty();
    }

    return 0;
}

if (mode == "exit")
{
    Environment.Exit(0);
}

console.SizeChanged += size => Say($"size {size.Columns}x{size.Rows}");
Say("READY");
byte[] buffer = new byte[64];
while (true)
{
    int read = await console.Input.ReadAsync(buffer);
    if (read == 0)
    {
        return 3;
    }

    Say("got " + Convert.ToHexString(buffer, 0, read));
    if (buffer.AsSpan(0, read).Contains((byte)'q'))
    {
        return 0;
    }
}

static void Stty()
{
    using var process = System.Diagnostics.Process.Start("stty", "-a");
    process.WaitForExit();
}
