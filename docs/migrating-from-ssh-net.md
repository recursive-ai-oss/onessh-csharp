# Migrating from SSH.NET

This page puts the common jobs of [SSH.NET](https://sshnet.github.io/SSH.NET/) beside their OneSsh form. It is not a
compatibility layer: the types and the behaviour differ. SSH.NET is described from its published documentation. OneSsh is an
independent project and is not affiliated with SSH.NET.

**SFTP is not part of OneSsh,** and there is no published package that adds it. If your program uses `SftpClient`, keep SSH.NET
for that part. To copy files over SCP, see [Copying files](scp.md). [What has no equivalent](#what-has-no-equivalent) lists the rest.

The OneSsh examples on this page are compiled with the library (`samples/MigrationSnippets`). They use these namespaces:

```text
using System.Net;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
```

## Two ways in

- **The one-line `Ssh.*` calls** read your environment as the `ssh` command does: `~/.ssh/config`, `known_hosts`, the default
  identity files and the ssh-agent. SSH.NET's documentation shows nothing like it: there you name everything in code.
- **`SshClientSettings` with `SshConnection`** reads no file and no environment variable unless you ask. It is the closer match to
  `SshClient`, and most of this page uses it.

<!-- SSH.NET -->
```csharp
using var client = new SshClient("host.example.com", "alice", password);
client.Connect();
using SshCommand command = client.RunCommand("uptime");
Console.WriteLine(command.Result);
```

```csharp
SshResult result = await Ssh.RunAsync("alice@host.example.com", "uptime");
Console.WriteLine(result.StandardOutput);
```

## From synchronous to asynchronous

OneSsh has no synchronous calls, and its streams do not implement `Read` and `Write`. Use `await`, `await using`, `ReadAsync` and
`WriteAsync`. Where a method cannot become `async`, block once at the outermost call with `.GetAwaiter().GetResult()`, on a
thread that may block.

One `SshConnection` may be used by several tasks at once. Each command, shell or forward gets its own channel.

## Host keys

This is the change to plan for. In SSH.NET you verify the server by handling `HostKeyReceived` and setting `CanTrust`; with no
handler the connection goes ahead with whatever key the server shows (observed with SSH.NET 2026.0.1). OneSsh has no default:
`SshClientSettings.HostKeyVerifier` must be set, and a key that nothing vouches for is refused with
`SshHostKeyUnknownException`. The one-line calls refuse it too.

<!-- SSH.NET -->
```csharp
client.HostKeyReceived += (sender, e) => e.CanTrust = e.FingerPrintSHA256 == expected;
```

So before you move, find out which key each server should have, **from a source other than the connection itself**: ask its
administrator, or run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server. Then pick the verifier that fits.

A pinned fingerprint. It is the value of `FingerPrintSHA256` with `SHA256:` in front:

```csharp
ISshHostKeyVerifier pinned = SshHostKeyVerifiers.Fingerprint("SHA256:P0Mo5h+Vw6OBC2wsam4iMTTNvssnICNOuJsHsMw2e4o");
```

A server usually has several host keys, and a fingerprint does not say which kind it belongs to. When the server first shows
another one, OneSsh connects again and asks for the other kinds; only the pinned key is accepted. With the whole public key
OneSsh asks for that kind at once.

```csharp
ISshHostKeyVerifier pinned = SshHostKeyVerifiers.PublicKey(
    SshPublicKey.ParseAuthorizedKey(await File.ReadAllTextAsync("host_key.pub", cancellationToken)));
```

A `known_hosts` file, as `ssh` keeps it, or one you ship with the program:

```csharp
ISshHostKeyVerifier fromFiles = SshHostKeyVerifiers.KnownHosts("known_hosts");
```

Record the key the first time and require the same one afterwards. The first connection is not verified, so use it only where an
attacker cannot be in the path at that moment, and keep the file:

```csharp
ISshHostKeyVerifier firstUse = SshHostKeyVerifiers.AcceptNew("known_hosts");
```

Host certificates from your authority, or your own rule (a database lookup, say):

```csharp
SshPublicKey authority = SshPublicKey.ParseAuthorizedKey(await File.ReadAllTextAsync("host_ca.pub", cancellationToken));
ISshHostKeyVerifier byAuthority = SshHostKeyVerifiers.CertificateAuthorities(authority);

ISshHostKeyVerifier byDatabase = SshHostKeyVerifiers.Callback((context, _) =>
{
    string expected = LookUpFingerprint(context.Host, context.Port);
    return ValueTask.FromResult(new SshHostKeyDecision(
        context.HostKey.Fingerprint == expected ? SshHostKeyStatus.Trusted : SshHostKeyStatus.Mismatch));
});
```

A changed or revoked key raises `SshHostKeyMismatchException`. Treat it as an incident until someone has confirmed the new key.

## Logging in

### Password

<!-- SSH.NET -->
```csharp
using var client = new SshClient("host.example.com", 22, "alice", password);
client.Connect();
```

```csharp
var settings = new SshClientSettings
{
    Host = "host.example.com",
    UserName = "alice",
    Credentials = [SshCredential.Password(password)],
    HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(),
};
await using SshConnection connection = await SshConnection.ConnectAsync(settings, cancellationToken);
```

`KnownHosts()` without a path reads the user's and the system's `known_hosts` files.

For a server that demands a new password (`PasswordExpired` in SSH.NET), set
`SshPasswordCredential.ChangePassword`.

### Private key

<!-- SSH.NET -->
```csharp
using var key = new PrivateKeyFile("id_ed25519");
using var client = new SshClient("host.example.com", "alice", key);
```

```csharp
using SshPublicKeyCredential key = SshCredential.PrivateKeyFile("id_ed25519");
SshClientSettings withKey = SshClientSettings.For("alice@host.example.com", SshHostKeyVerifiers.KnownHosts(), key);
```

OpenSSH-format and PEM files (PKCS #1, PKCS #8, SEC 1, encrypted or not) are read. SSH.NET also reads ssh.com and PuTTY files;
convert a PuTTY key once with `puttygen key.ppk -O private-openssh-new -o key`. For a user certificate, pass it as the third
argument.

### Encrypted private key

<!-- SSH.NET -->
```csharp
using var key = new PrivateKeyFile("id_ed25519", passphrase);
```

```csharp
using SshPublicKeyCredential key = SshCredential.PrivateKeyFile("id_ed25519", passphrase);
```

Or ask only when the server has accepted the public key (an encrypted PEM file then needs its `.pub` beside it):

```csharp
using SshPublicKeyCredential key = SshCredential.PrivateKeyFile(
    "id_ed25519", _ => ValueTask.FromResult<char[]?>(passphrase.ToCharArray()));
```

### Keyboard-interactive

<!-- SSH.NET -->
```csharp
var method = new KeyboardInteractiveAuthenticationMethod("alice");
method.AuthenticationPrompt += (sender, e) =>
{
    foreach (AuthenticationPrompt prompt in e.Prompts)
    {
        prompt.Response = password;
    }
};
using var client = new SshClient(new ConnectionInfo("host.example.com", "alice", method));
```

```csharp
var interactive = new SshKeyboardInteractiveCredential((name, instruction, prompts, _) =>
{
    var answers = new byte[prompts.Count][];
    for (int i = 0; i < answers.Length; i++)
    {
        answers[i] = Encoding.UTF8.GetBytes(password);
    }

    return ValueTask.FromResult<IReadOnlyList<byte[]>>(answers);
});
```

Each prompt has `Prompt` and `Echo`. The answers are wiped after they are sent, so return new arrays every time.

### Several factors

Put every credential in `Credentials`, in the order to try them. When the server accepts one and asks for more, the next that
fits is used, as with several `AuthenticationMethod`s in SSH.NET's `ConnectionInfo`.

```csharp
using SshPublicKeyCredential key = SshCredential.PrivateKeyFile("id_ed25519");
SshClientSettings twoFactors = settings with { Credentials = [key, SshCredential.Password(password)] };
```

## Running commands

### Output, errors and exit status

<!-- SSH.NET -->
```csharp
using SshCommand command = client.RunCommand("make test");
Console.WriteLine(command.Result);
Console.Error.WriteLine(command.Error);
int? status = command.ExitStatus;
string? signal = command.ExitSignal;
```

```csharp
SshResult result = await connection.RunAsync("make test", cancellationToken);
Console.WriteLine(result.StandardOutput);
Console.Error.WriteLine(result.StandardError);
int? status = result.ExitStatus;
string? signal = result.ExitSignal;
```

A non-zero exit is a result, not an exception. Call `result.EnsureSuccess()` to get an `SshExitException` instead.
`RunAsync` holds all output in memory, up to `SshClientSettings.MaxCollectedOutputBytes`; beyond that, stream it.

### Output as it arrives

<!-- SSH.NET -->
```csharp
using SshCommand command = client.CreateCommand("journalctl -f");
Task running = command.ExecuteAsync(cancellationToken);
using var lines = new StreamReader(command.OutputStream);
```

Line by line. This throws `SshExitException` after the last line if the command failed:

```csharp
await foreach (string line in connection.RunLinesAsync("journalctl -f", cancellationToken))
{
    Console.WriteLine(line);
}
```

With streams, for input or binary output. Standard output and standard error share the channel's window, so read both at the
same time; output that nobody reads stops the command.

```csharp
await using SshSession session = await connection.ExecuteAsync("sort", cancellationToken);
await session.StandardInput.WriteAsync("b\na\n"u8.ToArray(), cancellationToken);
await session.StandardInput.DisposeAsync(); // end of input

Task copyOutput = session.StandardOutput.CopyToAsync(Console.OpenStandardOutput(), cancellationToken);
Task copyError = session.StandardError.CopyToAsync(Console.OpenStandardError(), cancellationToken);
await Task.WhenAll(copyOutput, copyError);
SshExit exit = await session.WaitForExitAsync(cancellationToken);
```

## Shell

`ShellStream` in SSH.NET is one stream with `Expect`, `ReadLine` and `WriteLine`. OneSsh gives the raw streams of the session
and has none of those helpers. To drive a program by its prompts, read the output and match it yourself; where you only need to
run commands, run each with `RunAsync` instead.

<!-- SSH.NET -->
```csharp
using ShellStream shell = client.CreateShellStream("xterm", 80, 24, 800, 600, 1024);
shell.WriteLine("ls");
string output = shell.Read();
```

```csharp
await using SshSession shell = await connection.OpenShellAsync(new PtyRequest(), cancellationToken: cancellationToken); // xterm, 80 by 24
await shell.StandardInput.WriteAsync("ls\nexit\n"u8.ToArray(), cancellationToken);
using var reader = new StreamReader(shell.StandardOutput);
string output = await reader.ReadToEndAsync(cancellationToken);
```

`ResizeAsync` stands in for `ChangeWindowSize`. To hand the program's own console to a remote shell, as `ssh host` does, call
`await connection.ShellAsync(cancellationToken)`.

## Forwarding

A forward runs from the call that creates it until it is disposed: there is no `AddForwardedPort`, `Start` or `Stop`.

<!-- SSH.NET -->
```csharp
var local = new ForwardedPortLocal("127.0.0.1", 8080, "db.internal", 5432);
var remote = new ForwardedPortRemote("127.0.0.1", 9000, "127.0.0.1", 3000);
var dynamic = new ForwardedPortDynamic("127.0.0.1", 1080);
client.AddForwardedPort(local);
local.Start();
```

```csharp
await using SshForward local = await connection.ForwardLocalAsync(
    new IPEndPoint(IPAddress.Loopback, 8080), "db.internal", 5432, cancellationToken);
await using SshForward remote = await connection.ForwardRemoteAsync("127.0.0.1", 9000, "127.0.0.1", 3000, cancellationToken);
await using SshForward socks = await connection.ForwardDynamicAsync(new IPEndPoint(IPAddress.Loopback, 1080), cancellationToken);

await local.Completion; // ends when the forward stops; faults when the connection is lost
```

Port 0 lets the system choose; `BoundPort` says which. To talk to a host behind the server without opening a port here,
`connection.OpenTcpAsync("db.internal", 5432)` returns a stream.

## Jump hosts and proxies

SSH.NET's `ConnectionInfo` takes a SOCKS4, SOCKS5 or HTTP proxy, and its documentation shows no jump host setting. OneSsh has
both. A jump host, as `ssh -J`; each hop has its own user, credentials and host key verifier:

```csharp
SshClientSettings bastion = settings with { Host = "bastion.example.com" };
SshClientSettings behind = settings with { Host = "10.0.0.5", JumpHosts = [bastion] };
await using SshConnection inner = await SshConnection.ConnectAsync(behind, cancellationToken);
```

A SOCKS5, SOCKS4a or HTTP `CONNECT` proxy, with or without a login:

```csharp
SshClientSettings proxied = settings with
{
    OpenTransport = SshProxy.Socks5("proxy.example.com", 1080, "alice", password).To("host.example.com"),
};
```

`OpenTransport` also takes `SshProxyCommand.Transport`, as `ProxyCommand`, or any code that returns a connected duplex
`Stream`.

## Keepalive, timeouts and cancellation

<!-- SSH.NET -->
```csharp
client.KeepAliveInterval = TimeSpan.FromSeconds(30);
client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(10);
command.CommandTimeout = TimeSpan.FromMinutes(1);
```

```csharp
SshClientSettings timed = settings with
{
    ConnectTimeout = TimeSpan.FromSeconds(10), // opening the TCP connection
    Limits = SshLimits.Default with
    {
        KeepAliveInterval = TimeSpan.FromSeconds(30),
        KeepAliveCountMax = 3, // unanswered keepalives before giving up
        AuthenticationTimeout = TimeSpan.FromSeconds(30), // logging in
    },
};
```

There is no timeout property for a command or a copy. Every call takes a `CancellationToken`:

```csharp
using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
timeout.CancelAfter(TimeSpan.FromMinutes(1));
SshResult result = await connection.RunAsync("backup", timeout.Token); // OperationCanceledException after a minute
```

Cancelling `RunAsync` or `RunLinesAsync` asks the server to end the program with signal `TERM` and closes the channel. A server
may ignore the signal, so it does not promise that the remote process ends.

`connection.Completion` finishes when the connection ends, which replaces the `ErrorOccurred` event and polling `IsConnected`.
A lost connection faults it with an `SshException`, not always an `SshDisconnectedException`.

## Copying files with SCP

<!-- SSH.NET -->
```csharp
using var scp = new ScpClient("host.example.com", "alice", password);
scp.Connect();
scp.Upload(new FileInfo("report.csv"), "/tmp/report.csv");
scp.Download("/var/log/app.log", new FileInfo("app.log"));
```

```csharp
await connection.UploadAsync("report.csv", "/tmp/report.csv", cancellationToken: cancellationToken);
await connection.DownloadAsync("/var/log/app.log", "app.log", cancellationToken: cancellationToken);
await connection.DownloadAsync("/etc/myapp", "backup", new ScpOptions { Recursive = true }, cancellationToken);
```

There is no separate client: copies use the same connection as commands. Streams work too
(`UploadAsync(stream, length, remotePath)`, `DownloadAsync(remotePath, stream)`), and `ScpOptions.Progress` replaces the
`Uploading` and `Downloading` events. Remote paths are always quoted for a POSIX shell, so `~` and wildcards are literal, and
servers without such a shell are not supported. See [scp.md](scp.md).

## Old devices

SSH.NET's documentation lists algorithms such as `diffie-hellman-group1-sha1`, `ssh-rsa` and the CBC ciphers as supported.
OneSsh implements them but offers none of them until you name them. When nothing matches, `SshNegotiationException` says what
the server offers and what to add.

Add only what the device needs:

```csharp
SshClientSettings oldDevice = settings with
{
    Algorithms = SshAlgorithms.Default(SshRole.Client).Add("diffie-hellman-group14-sha1", "ssh-rsa", "aes128-cbc", "hmac-sha1"),
};
```

`SshAlgorithms.Legacy(SshRole.Client)` turns on all of them at once; prefer naming. `SshAlgorithms.IsAvailable` answers for one
name on this platform, and [algorithms.md](algorithms.md) has the list.

## Exceptions

OneSsh exceptions live in `RecursiveAI.OneSsh` and derive from its `SshException`.

| SSH.NET | OneSsh |
|---|---|
| `SshAuthenticationException` | `SshAuthenticationException`, with the methods tried and those the server allows |
| `SshConnectionException` | `SshDisconnectedException`; `SshProtocolException` when the server breaks the protocol |
| `CanTrust = false` in `HostKeyReceived` | `SshHostKeyUnknownException`, `SshHostKeyMismatchException` |
| `SshOperationTimeoutException` | `TimeoutException` (opening the transport), `OperationCanceledException` (your token) |
| `SocketException` | `SocketException` |
| `ProxyException` | `SshProxyException`; `SshJumpHostException` for a jump host; a failing proxy command raises what a lost connection raises |
| `ScpException` | `SshScpException` |
| `SshPassPhraseNullOrEmptyException` | `PkcsPasswordException` (from OneCrypto) from `PrivateKeyFile` |
| `SshException` | `SshException` |
| (none) | `SshNegotiationException`, `SshChannelOpenException`, `SshRequestRefusedException`, `SshExitException`, `SshOutputLimitException`, `SshConfigurationException` |

```csharp
try
{
    await using SshConnection checkedConnection = await SshConnection.ConnectAsync(settings, cancellationToken);
    (await checkedConnection.RunAsync("uptime", cancellationToken)).EnsureSuccess();
}
catch (SshHostKeyException e)
{
    Console.Error.WriteLine($"Host key of {e.Host} not accepted: {e.Fingerprint}");
}
catch (SshAuthenticationException e)
{
    Console.Error.WriteLine($"Login refused. The server allows: {string.Join(", ", e.MethodsAllowed)}");
}
catch (SshException e)
{
    Console.Error.WriteLine(e.Message);
}
```

## What has no equivalent

- **SFTP** (`SftpClient`): no published package adds it. `OpenSubsystemAsync("sftp")` gives the raw channel; the SFTP protocol is
  yours.
- **NETCONF** (`NetConfClient`): `OpenSubsystemAsync("netconf")` gives the raw channel; the NETCONF protocol is yours.
- **ssh.com and PuTTY key files**: convert them (above).
- **Synchronous methods** and `BeginExecute`/`EndExecute`.
- **`ShellStream` helpers** (`Expect`, `ReadLine`, `WriteLine`, `DataAvailable`).
- **Pluggable SCP path quoting** (`RemotePathTransformation`).
- **MD5 fingerprints** (`FingerPrintMD5`). The negotiated algorithms (`ConnectionInfo.CurrentKeyExchangeAlgorithm` and its
  neighbours) and the server's version string (`ServerIdentificationReceived`) are in `connection.TransportInfo`.
- **Forward events** (`RequestReceived`).
- **Logging** of the client's protocol traffic.
