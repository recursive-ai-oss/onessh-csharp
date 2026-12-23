# Hosting

Two adapter packages run a server inside an application. The settings, the authentication and policy stages and the limits are
those of [server.md](server.md).

## The generic host

`RecursiveAI.OneSsh.Hosting` depends on `Microsoft.Extensions.Hosting.Abstractions`.

```csharp
using System.Net;
using Microsoft.Extensions.Hosting;
using RecursiveAI.OneSsh.Hosting;
using RecursiveAI.OneSsh.Server;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Services.AddSshServer(new IPEndPoint(IPAddress.Any, 2222), services => new SshServerSettings
{
    HostKeys = [new SshHostKey(hostKey)],
    Authenticator = SshAuthenticators.AuthorizedKeys("/etc/myapp/authorized_keys"),
    Policy = new SshSessionPolicy { AllowExec = true },
    Exec = async (session, cancellationToken) =>
    {
        await session.StandardOutput.WriteAsync("hello\n"u8.ToArray(), cancellationToken);
        return 0;
    },
});
await builder.Build().RunAsync();
```

- Each `AddSshServer` call is one server. The settings can come from the application's services.
- A server that cannot start fails the host's start: an `IOException` naming the end point when it cannot listen, an
  `ArgumentException` when there is no host key.
- Stopping drains all servers at once: no new connection, session or forward, running programs may finish, and after the host's
  `HostOptions.ShutdownTimeout` (30 s by default) what is left is closed.
- If a server stops accepting by itself, that is logged as Critical and the application is stopped.

## Kestrel

Behind a reverse proxy or a load balancer every client arrives from one address, so raise `MaxStartupsPerSource` or set it to
0 there ([server.md](server.md)).

`RecursiveAI.OneSsh.AspNetCore` depends on `Microsoft.AspNetCore.Connections.Abstractions`. Kestrel listens and owns each
connection's lifetime; HTTP and SSH endpoints share the application.

```csharp
using Microsoft.AspNetCore.Connections;
using RecursiveAI.OneSsh.AspNetCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton(settings); // an SshServerSettings, as above
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenAnyIP(2222, listen => listen.UseConnectionHandler<SshConnectionHandler>());
    kestrel.ListenAnyIP(8080); // once Listen is used, HTTP end points are listed here too
});
WebApplication app = builder.Build();
app.MapGet("/", () => "hello");
app.Run();
```

- For a second SSH server with other settings: `listen.Run(new SshConnectionHandler(other).OnConnectedAsync)`.
- The client's address is the connection's, for `from=` rules, `AdmitConnection` and audit. The limits before login apply.
  Kestrel's own `Limits.MaxConcurrentConnections` applies first.
- When Kestrel stops, connections drain; its shutdown time then aborts them. An aborted or lost connection ends its sessions.

## Audit events in the log

The hosted service writes every audit event to `ILogger` (category `RecursiveAI.OneSsh.Audit`), then passes it to
`SshServerSettings.Audit` if one is set. On Kestrel, set `Audit` to an `SshAuditLogger` from the Hosting package, or to your own
sink.

| Level | Events |
|---|---|
| Critical | a server stopped accepting |
| Error | a session handler failed |
| Warning | a rejected login, a refusal (limit, policy, admission) |
| Information | an accepted login, session start and end, forwards |
| Debug | public key queries, the `none` method, policy grants, processes |

No password, key material or session data is logged. Command lines often carry secrets, so they are left out unless the sink has
`LogCommands = true` (set `Audit = new SshAuditLogger(logger) { LogCommands = true }`; the hosted service then adds no second
logger). Names that come from a client are escaped (control, format and line separator characters, quotes, backslashes) and cut at
512 characters.
