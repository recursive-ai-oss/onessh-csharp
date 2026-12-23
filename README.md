# OneSsh

Under development. Nothing is published yet, and the API can still change.

**An SSH client and server for .NET.** Run commands, open shells, forward ports and copy files with the ssh configuration,
keys and `known_hosts` you already have, or put an SSH server inside your own application.

```csharp
using RecursiveAI.OneSsh;

SshResult result = await Ssh.RunAsync("alice@build.example.com", "uptime");
Console.Write(result.StandardOutput);
```

That line reads `~/.ssh/config`, finds your key or agent, goes through any jump host, and checks the server's key, as `ssh`
does.

A server takes little more. Here anyone whose key is in `authorized_keys` can log in, and your code answers the commands they
send. They get no shell, no files and no forwarding, because the policy grants none:

```csharp
using System.Net;
using System.Text;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Server;

using SshHostKey hostKey = SshHostKey.LoadOrCreate("host_key");
await SshServer.RunAsync(new IPEndPoint(IPAddress.Loopback, 2222), new SshServerSettings
{
    HostKeys = [hostKey],
    Authenticator = SshAuthenticators.AuthorizedKeys("authorized_keys"),
    Policy = new SshSessionPolicy { AllowExec = true },
    Exec = async (session, cancellationToken) =>
    {
        await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes($"Hello, {session.Principal.Name}\n"), cancellationToken);
        return 0;
    },
}, CancellationToken.None);
```

```console
$ dotnet add package RecursiveAI.OneSsh
$ ssh -p 2222 alice@localhost hello
Hello, alice
```

## Why OneSsh

- **Client and server in one library.** The usual .NET choice, SSH.NET, is a client. OneSsh also serves: your own users, each
  with a policy that says what they may do. Whatever the policy does not grant is refused.
- **It never trusts a server silently.** An unknown host key is an error that names the fix. A changed key is always refused.
- **It reads your `ssh_config`.** Host aliases, jump hosts, agents, certificates and forwardings work as they do with `ssh`. A
  setting it cannot follow is an error, not something it skips.
- **It connects to old devices, but only when you ask.** Weak algorithms are off. When a switch or router offers nothing else,
  the error gives the exact setting to add.
- **No native libraries.** Managed code on .NET 10, ready for NativeAOT and trimming, on Linux, macOS and Windows. The client
  also runs [in the browser](docs/browser.md) over a WebSocket.

Also in it: post-quantum key exchange, SSH certificates, keys on smart cards, Kerberos login, and SOCKS, agent and X11
forwarding.

## Packages

| Package | For |
|---|---|
| `RecursiveAI.OneSsh` | The client and the server |
| `RecursiveAI.OneSsh.Hosting` | Running a server under the .NET generic host |
| `RecursiveAI.OneSsh.AspNetCore` | Serving SSH from Kestrel |
| `RecursiveAI.OneSsh.Cli` | [`onessh`](docs/tool.md), a command-line client and a server for your own account |

## Limits

- There is no SFTP here; file copies use `scp`.
- The server runs as the user who starts it. It is not a replacement for the system's `sshd`.
- The code has not been independently audited yet.

## Documentation

- **Start here:** [client](docs/client.md), [server](docs/server.md), [samples](samples),
  [moving from SSH.NET](docs/migrating-from-ssh-net.md)
- **Look up:** [ssh_config](docs/ssh-config.md), [host keys](docs/known-hosts.md), [logging in](docs/authentication.md),
  [certificates and revocation](docs/certificates.md), [algorithms and old devices](docs/algorithms.md),
  [forwarding](docs/forwarding.md), [scp](docs/scp.md),
  [terminals](docs/terminal.md), [hosting](docs/hosting.md)
- **Underneath:** [the protocol core](docs/core.md), to drive SSH over a transport of your own, [transport](docs/transport.md),
  [connection](docs/connection.md)
- [Building from source](docs/building.md), [changelog](CHANGELOG.md)

OneSsh is unaffiliated with other products of that name.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option. Copyright (c) Recursive AI, LLC.
