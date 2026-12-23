// Shows: a server with the application's own users, where each may run exactly one command, served by the application.
using System.Net;
using System.Text;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Server;

if (args is not [string hostKeyFile, string port])
{
    Console.Error.WriteLine("usage: AppUsersServer host-key-file port   (passwords from ALICE_PASSWORD and BOB_PASSWORD)");
    return 2;
}

// An application would load password verifiers from its own store (SshPasswordList.AddVerifier).
using var users = new SshPasswordList();
foreach (string name in (string[])["alice", "bob"])
{
    string variable = name.ToUpperInvariant() + "_PASSWORD";
    users.Add(name, Environment.GetEnvironmentVariable(variable) is { Length: > 0 } password
        ? password
        : throw new InvalidOperationException($"Set {variable}."));
}

using SshHostKey hostKey = SshHostKey.LoadOrCreate(hostKeyFile);
var settings = new SshServerSettings
{
    HostKeys = [hostKey],
    Authenticator = users,

    // Whatever the client asks for, the forced command is what arrives. Everything not granted here is refused.
    Authorize = (principal, _) => ValueTask.FromResult(principal.Name switch
    {
        "alice" => new SshSessionPolicy { AllowExec = true, ForcedCommand = "status" },
        "bob" => new SshSessionPolicy { AllowExec = true, ForcedCommand = "whoami" },
        _ => SshSessionPolicy.None,
    }),
    Exec = async (session, cancellationToken) =>
    {
        string? answer = session.Command switch
        {
            "status" => $"up {TimeSpan.FromMilliseconds(Environment.TickCount64):d\\.hh\\:mm}\n",
            "whoami" => $"{session.Principal.Name}\n",
            _ => null,
        };
        if (answer is null)
        {
            return 127;
        }

        await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(answer), cancellationToken);
        return 0;
    },
};

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};
await SshServer.RunAsync(new IPEndPoint(IPAddress.Loopback, int.Parse(port)), settings, TimeSpan.FromSeconds(10),
    listening => Console.WriteLine($"Listening on {listening}. Ctrl+C stops."), stop.Token);
return 0;
