using System;
using System.IO;
using System.Text;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;

Console.WriteLine(Smoke.Run());
await Adapters.RunAsync();

// The native terminal calls only show their trimmed form here: start a command on a pseudo-terminal.
await using (ISshProcess process = await new SshProcessBackend().StartAsync(new SshProcessRequest
{
    Command = "echo on-a-terminal"u8.ToArray(),
    Terminal = new PtyRequest("xterm", 80, 24, 0, 0, SshTerminalModes.Encode([new(53, 1)])),
}))
{
    var output = new MemoryStream();
    SshProcessExit exit = await process.CopyStreamsAsync(Stream.Null, output, Stream.Null).WaitAsync(TimeSpan.FromSeconds(30));
    string text = Encoding.UTF8.GetString(output.ToArray());
    if (exit.ExitStatus != 0 || !text.Contains("on-a-terminal", StringComparison.Ordinal))
    {
        throw new InvalidOperationException($"the terminal run failed: {exit} {text}");
    }
}

using (SshConsole console = SshConsole.Open())
{
    Console.WriteLine($"ok: pseudo-terminal; console input terminal: {console.IsInputTerminal}");
}
