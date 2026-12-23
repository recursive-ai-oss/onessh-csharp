# OneSsh

**An SSH client and server for .NET.** Run commands, open shells, forward ports and copy files with the ssh configuration,
keys and `known_hosts` you already have, or put an SSH server inside your own application.

```csharp
using RecursiveAI.OneSsh;

SshResult result = await Ssh.RunAsync("alice@build.example.com", "uptime");
Console.Write(result.StandardOutput);
```

Managed code with no native libraries, ready for NativeAOT and trimming. Unknown host keys are refused with an error that says
what to do, and a server refuses whatever its policy does not grant.

| Package | For |
|---|---|
| `RecursiveAI.OneSsh` | The client and the server |
| `RecursiveAI.OneSsh.Hosting` | Running a server under the .NET generic host |
| `RecursiveAI.OneSsh.AspNetCore` | Serving SSH from Kestrel |
| `RecursiveAI.OneSsh.Cli` | The `onessh` command: `dotnet tool install --global RecursiveAI.OneSsh.Cli` |

There is no SFTP in these packages, and the code has not been independently audited yet.

[Documentation, samples and source](https://github.com/recursive-ai-oss/onessh-csharp) ·
[Moving from SSH.NET](https://github.com/recursive-ai-oss/onessh-csharp/blob/main/docs/migrating-from-ssh-net.md)

OneSsh is unaffiliated with other products of that name.
