# In a browser

A .NET WebAssembly app can log in to an SSH server and run commands. A browser has no TCP sockets, so the bytes go over a
WebSocket (RFC 6455) to a proxy that relays them to the server's SSH port. SSH runs from the page to the server: the proxy
carries ciphertext.

```csharp
var settings = new SshClientSettings
{
    Host = "server.example",                 // the SSH server, for host key verification
    UserName = "deploy",
    Credentials = [SshCredential.PrivateKey(keyFileBytes)],
    HostKeyVerifier = SshHostKeyVerifiers.Fingerprint("SHA256:…"),
    OpenTransport = SshWebSocket.Transport(new Uri("wss://proxy.example/ssh")),
};
await using SshConnection connection = await SshConnection.ConnectAsync(settings);
SshResult result = await connection.RunAsync("uname -a");
```

`SshWebSocket.Transport` works the same in any .NET process. `SshWebSocket.ToStream` wraps a WebSocket you opened yourself.

## What the proxy must do

- Open one TCP connection to the SSH server for each WebSocket.
- Relay bytes both ways in **binary** messages. Message boundaries mean nothing: it may split and join as it likes. The client
  sends messages of at most 64 KiB.
- When the server closes the TCP connection, close the WebSocket with status 1000. For a failure, use another status or drop
  the connection.
- Honour backpressure towards the browser if it can, and not time out an idle connection sooner than the client's keepalive
  (`SshLimits.KeepAliveInterval`, off by default; a browser sends no WebSocket pings on request).

## What the proxy is not trusted with

It can read nothing of the session and change nothing unnoticed. What proves that the far end is the server is the host key
check, so **pin the host key or check it in a callback**, with a value that did not come through the proxy. There is no
`known_hosts` file in a browser. A verifier that does not know the key makes the connection fail with
`SshHostKeyUnknownException`; a different pinned key, with `SshHostKeyMismatchException`.

The proxy does see who connects where, the amount and timing of traffic, and anything in the WebSocket address. It can delay
or cut the connection; a cut is reported as a lost connection (`SshDisconnectedException`), never as the normal end of a
command's output. Who may use the proxy, and which servers it reaches, is the proxy's to control.

A browser receives whatever is sent, read or not. The client drops the connection when more than `maxBufferedBytes` (64 MiB
by default) wait unread. If you raise the number of busy channels or their windows, keep the limit above what they allow the
server to send.

## Algorithms

The browser platform has hashes and HMAC but no AES and no private-key RSA or elliptic curves, so what is left is what
OneCrypto implements itself.

| | In a browser |
|---|---|
| Key exchange | `mlkem768x25519-sha256`, `curve25519-sha256`; with a OneCrypto that has them, `sntrup761x25519-sha512` and finite-field DH. No NIST-curve ECDH. |
| Host keys | Ed25519, ECDSA, RSA and their certificates are all verified. |
| Ciphers | `chacha20-poly1305@openssh.com` only, and only with a OneCrypto that has ChaCha20-Poly1305. No AES in any mode. |
| MACs | None is needed: the one cipher authenticates itself. |
| Compression | `zlib@openssh.com`, `zlib`. |

**With published OneCrypto 1.0.1 there is no cipher, so a browser cannot connect**: connecting throws
`SshNegotiationException` for the cipher category, with an empty "Offered here" list. The server must also speak strict key
exchange (OpenSSH 9.6 and later, and patched older ones), because ChaCha20-Poly1305 is withheld from peers without it.

## Logging in

| Method | In a browser |
|---|---|
| `none`, password, keyboard-interactive | works |
| publickey: unencrypted Ed25519 key file, with or without an OpenSSH certificate | works |
| publickey: encrypted key file | no: the usual AES encryption cannot be opened, and OneCrypto does not open ChaCha20-Poly1305 key files |
| publickey: ECDSA or RSA key file | no: signing needs the platform |
| publickey: your own `ISigningKey` (for example a signing service) | any algorithm it can sign |
| ssh-agent | no |

A key held by a page is as safe as the page: any script running in it can read it.

## What does not work

These throw `PlatformNotSupportedException`, and the platform analyzer (CA1416) warns at compile time where it can: the
server; processes and the console (`ShellAsync`, `RunOnConsoleAsync`; `OpenShellAsync` with your own terminal works);
listening and remote forwards (`OpenTcpAsync` and `OpenUnixSocketAsync` work); ssh-agent and agent forwarding; proxy
commands and TCP transports; `known_hosts` and `ssh_config` files, the one-line `Ssh.*` calls that read them, and copying to
or from local files (copying to or from a `Stream` works).

The transport and the connection are asynchronous only, and the browser runtime has one thread: never block on a task.

## Trying it

`tests/WasmSmoke` publishes a small app, starts an `sshd` and a test relay on loopback, runs the app in a headless browser
and prints the algorithms, commands' output and exit statuses:

```sh
tools/peers/openssh.sh ~/peers/openssh
browser=$(tools/peers/chrome-headless.sh ~/peers/chrome | tail -1)
ONESSH_OPENSSH=~/peers/openssh ONESSH_BROWSER=$browser tests/WasmSmoke/run.sh /tmp/onessh-wasm
```

It needs the `wasm-tools` workload. The relay in it is test code, not a proxy to deploy.
