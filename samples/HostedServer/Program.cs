// Shows: a server run by the .NET generic host, which starts it, drains it on shutdown and logs its audit events.
using System.Net;
using System.Text;
using Microsoft.Extensions.Hosting;
using RecursiveAI.OneSsh.Hosting;
using RecursiveAI.OneSsh.Server;

if (args is not [string hostKeyFile, string authorizedKeys, string port])
{
    Console.Error.WriteLine("usage: HostedServer host-key-file authorized-keys-file port");
    return 2;
}

using SshHostKey hostKey = SshHostKey.LoadOrCreate(hostKeyFile);
HostApplicationBuilder builder = Host.CreateApplicationBuilder();

// The factory overload can take what it needs from the application's services.
builder.Services.AddSshServer(new IPEndPoint(IPAddress.Loopback, int.Parse(port)), services => new SshServerSettings
{
    HostKeys = [hostKey],
    Authenticator = SshAuthenticators.AuthorizedKeys(authorizedKeys),
    Policy = new SshSessionPolicy { AllowExec = true },
    Exec = async (session, cancellationToken) =>
    {
        byte[] answer = Encoding.UTF8.GetBytes($"You asked for: {session.Command}\n");
        await session.StandardOutput.WriteAsync(answer, cancellationToken);
        return 0;
    },
});

await builder.Build().RunAsync();
return 0;
