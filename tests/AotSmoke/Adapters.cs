using System;
using System.Net;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.AspNetCore;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Hosting;
using RecursiveAI.OneSsh.Server;

/// <summary>A command run against a server under the generic host and against one on Kestrel.</summary>
internal static class Adapters
{
    public static async Task RunAsync()
    {
        using ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = SshAuthenticators.Password((user, _, _) => ValueTask.FromResult<SshPrincipal?>(new SshPrincipal(user))),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = async (session, token) =>
            {
                await session.StandardOutput.WriteAsync("ok"u8.ToArray(), token);
                return 0;
            },
        };

        HostApplicationBuilder generic = Host.CreateApplicationBuilder();
        generic.Services.AddSshServer(new IPEndPoint(IPAddress.Loopback, 0), settings);
        using (IHost host = generic.Build())
        {
            await host.StartAsync();
            int port = 0;
            foreach (IHostedService service in host.Services.GetServices<IHostedService>())
            {
                port = service is SshServerHostedService ssh ? ssh.LocalEndPoint!.Port : port;
            }

            await ConnectAsync(port);
            await host.StopAsync();
        }

        int free;
        using (var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            free = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        WebApplicationBuilder web = WebApplication.CreateSlimBuilder();
        web.Services.AddSingleton(settings);
        web.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, free, listen => listen.UseConnectionHandler<SshConnectionHandler>()));
        await using WebApplication app = web.Build();
        await app.StartAsync();
        await ConnectAsync(free);
        await app.StopAsync();
        Console.WriteLine("ok: generic host and Kestrel");
    }

    private static async Task ConnectAsync(int port)
    {
        await using SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = port,
            UserName = "smoke",
            Credentials = [SshCredential.Password("smoke")],
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
        });
        SshResult result = await connection.RunAsync("run");
        if (result.StandardOutput != "ok")
        {
            throw new InvalidOperationException("the command did not run");
        }
    }
}
