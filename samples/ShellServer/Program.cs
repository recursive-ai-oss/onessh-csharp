// Shows: a server for the keys in an authorized_keys file, with real shells and commands on a real terminal.
// Whoever logs in acts as the user running this program.
using System.Net;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Server;

if (args is not [string hostKeyFile, string authorizedKeys, string port])
{
    Console.Error.WriteLine("usage: ShellServer host-key-file authorized-keys-file port");
    return 2;
}

using SshHostKey hostKey = SshHostKey.LoadOrCreate(hostKeyFile);
SshServerSettings settings = new SshServerSettings
{
    HostKeys = [hostKey],
    Authenticator = SshAuthenticators.AuthorizedKeys(authorizedKeys),

    // Options on a line of the file can only narrow this.
    Policy = new SshSessionPolicy { AllowShell = true, AllowExec = true, AllowPty = true },
}.WithProcesses();

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};
await SshServer.RunAsync(new IPEndPoint(IPAddress.Loopback, int.Parse(port)), settings, TimeSpan.FromSeconds(10),
    listening => Console.WriteLine($"Listening on {listening}. Ctrl+C stops."), stop.Token);
return 0;
