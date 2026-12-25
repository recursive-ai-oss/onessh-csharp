# Client behaviour

## Destinations

The one-line calls take `[user@]host` or `ssh://[user@]host[:port]`, the two forms of ssh(1).

- In the first form the user ends at the last `@`, and everything after it is the host: `host:22` is a host name, not a port.
- An IPv6 address is written in brackets in the URI form (`ssh://[::1]:2222`); the first form takes it with or without.
- The URI form percent-decodes the user, and `%25` before an IPv6 zone identifier. It takes no password, parameters, path, query or
  fragment; a single trailing slash is accepted, as ssh accepts it.
- A user or port in the destination wins. Without them they come from `ssh_config`, else the user is `USER` (else `LOGNAME`,
  `USERNAME`, the process's user) and the port 22.
- A host that starts with `-` or contains white space, control characters or characters a shell acts on, and a user that starts with
  `-` or contains control characters, are argument errors.

## What the one-line calls read

The home directory is `HOME`, else `USERPROFILE`, else the user profile.
On iOS and tvOS there are no system-wide ssh files: nothing is read from `/etc/ssh`, which in a simulator is the Mac's.

- Configuration: `.ssh/config`, then the system's `ssh_config` (`/etc/ssh`, or `%ProgramData%\ssh` on Windows), resolved as
  [ssh-config.md](ssh-config.md) says. Either may be missing. A `Match exec` runs its command with the user's shell.
- Identity files: those the configuration names, else `.ssh/id_rsa`, `.ssh/id_ecdsa`, `.ssh/id_ed25519`, in order. A file is
  left out, and the authentication error says why, when it needs a passphrase and there is nothing to ask for it with (see
  [Questions](#ssh_askpass)), others have access to it (Unix), it cannot be read as a key, or the configuration named it and it
  does not exist. Security key files are not used.
- ssh-agent: the socket `IdentityAgent` names (a path, `SSH_AUTH_SOCK`, `$NAME` or `none`), else `SSH_AUTH_SOCK`.
- Host keys: the known hosts files the configuration names, else `.ssh/known_hosts`, `.ssh/known_hosts2` and the system's
  `ssh_known_hosts` and `ssh_known_hosts2`.

- PKCS #11 tokens and the host's keys, when the configuration asks for them (below).

Security keys are not read yet. `SshConnection` with explicit settings reads no file and no environment
variable.

### Keys, certificates and their order

User certificates come from the `CertificateFile` lines. Without any, `<identity>-cert.pub` is tried beside each identity file.
Certificates the agent holds are offered too. A certificate from a file is signed with the matching identity file, else with the
agent's key, which `IdentitiesOnly yes` allows only when the configuration names that key.

The order is the one ssh uses (observed against OpenSSH 10.6):

1. the `CertificateFile` certificates that the agent does not hold, in the files' order;
2. the agent's keys and certificates that the configuration names, in the agent's order;
3. the agent's other certificates, then its other keys, unless `IdentitiesOnly yes`;
4. the keys of the `PKCS11Provider`'s tokens, only those an identity file names under `IdentitiesOnly yes`;
5. the identity files that the agent does not hold, each followed by its `-cert.pub`.

An identity file names an agent key through its own public part, through `<file>.pub`, or by being a public key file itself, so
the private key need not be there, and an encrypted one works without its passphrase. A named key whose file opens without a
passphrase is signed with from the file. RSA keys sign with `rsa-sha2-256` or `rsa-sha2-512`, never `ssh-rsa`. A server
disconnects after too many refused keys, so with a full agent name the key and set `IdentitiesOnly`.

An agent is told which server a signature is for (see [forwarding.md](forwarding.md)). An agent never blocks a login: when it is absent, refuses or answers badly, the next key is tried. It has 10 seconds to list its
keys and 60 to sign (which includes a confirmation it asks of the user); after one signature times out the rest of its keys are
skipped. The authentication error says when the agent could not be used. On Windows only an agent on a Unix socket can be
reached; the OpenSSH named pipe is not supported yet.

With explicit settings, `SshCredential.PrivateKeyFile` takes an encrypted key file and its passphrase, or a callback for it, which is
called only after the server has accepted the public key, at most three times. The one-line calls take no callback: they use an
encrypted file through the agent or `SSH_ASKPASS`, and name it in the error otherwise.

With explicit settings, `SshCredential.AgentKeysAsync` gives a credential for each key of an agent and `SshCredential.AgentKey`
one for a given key.

With an agent key, the `OperationTimeout` of your agent client bounds listing the keys, not the signature of a login: that has
the default limit of 2 minutes, whatever the client says. `Limits.AuthenticationTimeout` (120 s) and the connect call's
cancellation token also end a login that is waiting for the agent.

### PKCS #11 tokens

`PKCS11Provider` (or `SshCredential.Pkcs11KeysAsync` with explicit settings) offers the keys of the tokens a PKCS #11 module
reaches; signing happens on the token. The module is native code and is loaded into this process (`ssh` uses a helper process),
from the path as written: no `%` tokens are expanded, as ssh expands none. The backend runs on 64-bit Linux and macOS.

- A token that holds certificates shows their public keys without the PIN, which is asked for once the server has accepted one.
  Its keys without a certificate are not offered.
- A token with no certificate hides which keys it has until the PIN is given, so it is asked for before anything is offered. (ssh
  also lists public key objects without the PIN; this library cannot yet.)
- A token with its own PIN pad is used in place of the question.
- A PIN is asked for through `SshPrompts.Pin`, or `SSH_ASKPASS`. **A wrong PIN is not tried again**, by any key or jump host of
  the connection: tokens lock. The authentication error says it was refused.
- With `BatchMode yes`, or nothing to ask with, a token that needs a PIN is passed over.
- A module that does not load, a token that cannot be read and a locked PIN are passed over, and the authentication error says
  why. `SshPrompts.Notice` is told at once. Keys that ask for the PIN before every signature (`CKA_ALWAYS_AUTHENTICATE`) cannot
  sign.

### Host-based login

With `HostbasedAuthentication yes` the keys `ssh_host_ed25519_key`, `ssh_host_ecdsa_key` and `ssh_host_rsa_key` beside the
system's `ssh_config` (with their `-cert.pub`) vouch for the local user, with the algorithms
`HostbasedAcceptedAlgorithms` names, in its order. ssh signs with them through the setuid `ssh-keysign` helper; **there is no
helper here**, so this works only where the process can read a host key itself. Otherwise the method is passed over and the
authentication error says so. `EnableSSHKeysign` is not consulted. The client's host name sent is what the connection's local
address resolves to (else this machine's name), with a final dot, as ssh sends it. `PreferredAuthentications` decides whether it
comes before public keys, which by default it does.

### SSH_ASKPASS

The program `SSH_ASKPASS` names is run when ssh would run it (observed against OpenSSH 10.6): `SSH_ASKPASS_REQUIRE` is `force`;
or `DISPLAY` or `WAYLAND_DISPLAY` is set and either there is no terminal or `SSH_ASKPASS_REQUIRE` is `prefer`. Never with
`never`, without `SSH_ASKPASS` (there is no built-in default), or with `BatchMode yes`. The one-line calls never ask on a
terminal themselves, so from a terminal they need `force` or `prefer`.

It gets the question as its only argument and prints the answer on one line, at most 1024 bytes; a non-zero exit gives up, and
that question is not put again. A bare name is looked up in `PATH`.

| Question | One-line calls | [onessh](tool.md) |
|---|---|---|
| Passphrase of an encrypted identity file (`NumberOfPasswordPrompts`, default three; 0 never asks) | yes | yes |
| PIN of a token (once) | yes | yes |
| Password, keyboard-interactive (`NumberOfPasswordPrompts`) | yes | yes |
| Unknown host key | **no: always refused** | yes, under `StrictHostKeyChecking ask` |

The one-line calls never accept an unknown host key, whatever the program prints: record it with `ssh`, or set
`StrictHostKeyChecking accept-new`. Where it is asked, only `yes` or the key's own fingerprint accepts; anything else, or a
failure, refuses. A changed or revoked key is never asked about. `SshPrompts.FromAskPass` gives the same answers to a program
using `SshConfiguredClient`.

### What the configuration changes

| Keyword | Effect |
|---|---|
| `HostName`, `Port`, `User`, `IdentityFile` | Where to connect, as whom, with which keys. |
| `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`, `Compression` | The algorithms offered. Without `HostKeyAlgorithms`, the kinds of host key already on file are offered first. |
| `PubkeyAuthentication no`, `PreferredAuthentications` without `publickey` | No key is offered; the error names the line. |
| `PKCS11Provider`, `HostbasedAuthentication`, `HostbasedAcceptedAlgorithms` | See above. |
| `UserKnownHostsFile`, `GlobalKnownHostsFile`, `HostKeyAlias`, `HashKnownHosts` | Where the host key is looked up and under what name. An alias is looked up without a port. |
| `StrictHostKeyChecking` | `ask` and `yes` refuse an unknown key. `accept-new` and `no` record it in the first user file; with `none` or `/dev/null` it is accepted and not recorded. A changed or revoked key is refused whatever the file says. |
| `ProxyJump` | The connection goes through these hosts. Each is resolved on its own: its own address, user, keys, known hosts and algorithms; nothing of the destination's is used for it. The first one's own `ProxyJump` or `ProxyCommand` applies, those of later ones do not (as ssh, observed against OpenSSH 10.6). What a jump host's block asks of a session or forwarding is ignored, as with `ssh -W`. At most 10; a loop is an error. A failed hop is an `SshJumpHostException`. |
| `ProxyCommand` | Run with the user's shell (`exec command`; `cmd.exe` on Windows) instead of opening TCP. Its standard error is this process's; closing the connection kills it and what it started. `ConnectTimeout` covers the handshake through it. |
| `RevokedHostKeys`, `ObscureKeystrokeTiming`, `StreamLocalBindMask`, `StreamLocalBindUnlink` | See [ssh-config.md](ssh-config.md#host-keys-and-sockets). |
| `LocalForward`, `DynamicForward`, `RemoteForward` | Set up on the connection, ending with it; the upload and download calls set up none, as `scp` does. No address means loopback (every address with `GatewayPorts yes`), `*` every address. One that cannot be made is passed over, as ssh goes on after its warning, unless `ExitOnForwardFailure yes`. `SshConnection.FailedForwardings` (and `SshForward.FailedForwardings` from a `Forward*` call) lists those passed over; the other one-shot calls do not report them. A `Forward*` call sets up its own first. |
| `ConnectTimeout` | Each TCP attempt, and the handshake up to the server's host key. Unset: 30 seconds for TCP. |
| `ConnectionAttempts`, `AddressFamily`, `BindAddress`, `TCPKeepAlive` | How the TCP connection is opened. |
| `ServerAliveInterval`, `ServerAliveCountMax` | Keepalives. A count of 0 gives up at the first interval of silence, as ssh does (observed against OpenSSH 10.6). |
| `RequiredRSASize` | A server with a smaller RSA host key is refused; a smaller RSA key of the user's is not offered. It only raises the floor of 1024 bits. |
| `RekeyLimit` | New keys after so much data or time. Without a time, the one hour default stays. |
| `SendEnv`, `SetEnv` | Variables requested for every session (`SshClientSettings.Environment`). The server may refuse them. |
| `UpdateHostKeys` | `yes` follows host key rotation in the first user file; `no` and `ask` record nothing. The default is `yes`, and `no` once `UserKnownHostsFile` or `VerifyHostKeyDNS` is set (see [known-hosts.md](known-hosts.md)). |
| `ForwardAgent` | `yes` (the agent `IdentityAgent` names), a socket path or `$NAME`, lent to commands and shells, never to SCP copies, subsystems or jump hosts (see [forwarding.md](forwarding.md)). Without an agent for the login, none is forwarded. |

These are an `SshConfigurationException` naming the keyword, because the calls cannot do them:

- a `RemoteForward` with port 0;
- `Tunnel`, `PubkeyAuthentication unbound`, `ProxyUseFdpass` and `RefuseConnection`;
- a command for a destination with a `RemoteCommand`, `SessionType none`, and `SessionType subsystem` for a shell.

`CanonicalizeHostname`, `KnownHostsCommand`, `CheckHostIP`, `ChannelTimeout`, `BindInterface`, `LocalCommand` and the session
keywords are followed; [ssh-config.md](ssh-config.md) says how. `RunAsync`, `RunLinesAsync` and `ShellAsync` follow
`RemoteCommand`, `RequestTTY` and `SessionType` as `ssh` does; `ExecuteAsync` does not run a `RemoteCommand`.

The upload and download calls only copy: like `scp`, they pass over the forwardings, `ForwardAgent`, `ForwardX11`,
`RemoteCommand`, `RequestTTY`, `LocalCommand` and `SessionType`.

`GSSAPIAuthentication yes` adds a [Kerberos login](authentication.md#kerberos), and `GSSAPIDelegateCredentials yes` forwards
the ticket with it.

Three keywords switch a login method on or off. `HostbasedAuthentication yes` adds a [host-based login](#host-based-login).
`PasswordAuthentication` and `KbdInteractiveAuthentication` are on unless the file says `no`, but these calls attempt the two
methods only when there is a program to ask: see [SSH_ASKPASS](#ssh_askpass).

Algorithms a file names that this library does not have are left out of the offer.

With explicit settings, `SshProxyCommand.Transport(command)` is the same transport for `SshClientSettings.OpenTransport`.

## Explicit settings

`SshClientSettings.For(destination, verifier, credentials)` builds settings from `user@host`, `user@host:port` or `ssh://` and
reads no file and no environment variable. Unlike the one-line calls it takes `:port` without the URI form, since no host alias
can be meant; a user is required.

## Private key files

`SshKeyFile`, `SshCredential.PrivateKeyFile`, `SshHostKey.FromFile` and every identity and host key file the library reads take
the OpenSSH format and PEM: PKCS #8 (`PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`), PKCS #1 (`RSA PRIVATE KEY`) and SEC 1
(`EC PRIVATE KEY`), the last two also with OpenSSL's `Proc-Type` encryption. Ed25519, ECDSA over the NIST curves and RSA sign.
PuTTY (`.ppk`) and ssh.com files are not read. The error for a form that cannot be read names the conversion command: for
those two, `puttygen <file> -O private-openssh -o <new file>`; for other forms, `ssh-keygen -p -f <file>`. `ssh-keygen` cannot
read a PEM key encrypted with single DES; `openssl pkey -provider legacy -provider default -aes256 -in <file> -out <new file>`
can. A file is at most 64 KiB.

Opening an encrypted key costs what its file asks for, up to about half a minute of one core, and about 1 GiB of memory for
scrypt. It runs on the calling thread and nothing cancels it, so an application that is given key files by others should not open
them with a passphrase on a request thread. A file asking for more than 4096 bcrypt rounds, 5,000,000 PBKDF2 iterations or a
scrypt N×r×p of 2^23 is refused. For an OpenSSH file with too many rounds, `ssh-keygen -p -a 100 -f <file>` encrypts it
again with fewer. A PKCS #8 file is best encrypted again, at a lower setting, by the program that wrote it: `ssh-keygen` cannot
read one whose scrypt setting needs more than about 32 MiB, and says that the passphrase is wrong.

An ECDSA key written by the `ssh-keygen` of macOS with `-m PEM` or `-m PKCS8` is not read: it carries the curve's parameters
instead of the curve's name. When such a file has a passphrase, the error may say that the passphrase is wrong. Rewrite the
file in the OpenSSH format with `ssh-keygen -p -f <file>`.

An encrypted PEM file does not show its public key. A passphrase asked for late, after the server accepts the key, therefore
needs `<file>.pub` beside it (`ssh-keygen -y -f <file>`). The one-line calls, without that file, ask for the passphrase before
they offer any key, even when an earlier key would have logged in.

A credential or host key made from a file owns its key: dispose it. One made from an `ISigningKey` of yours does not.

## Proxies

`SshProxy.Socks5`, `Socks4a` and `HttpConnect` give a transport for `SshClientSettings.OpenTransport`:
`OpenTransport = SshProxy.Socks5("proxy", 1080).To(host, port)`. Host names go to the proxy unresolved. SOCKS5 logs in with a
user name and password (RFC 1929) when the proxy asks, HTTP with Basic authentication sent with the first request; both travel
in the clear to the proxy. Each answer is read to its exact length (an HTTP answer's headers up to 16 KiB). A refusal or a
malformed answer is an `SshProxyException` with the proxy's code, and a proxy that cannot be reached is a `SocketException`.
`ssh_config` has no keyword for these.

**What a proxy sees.** It is told the destination's name and port, and every byte passes through it. SSH starts unencrypted: both
sides' version texts, the algorithms they offer, the key exchange values and the server's public host key can be read. The user
name, the login and the sessions come after that, encrypted; sizes and timing still show. A proxy can also change the bytes or
answer in the server's place. The host key check is what tells it from the server: a verifier that accepts any key gives such a
proxy the session, a password included.

**Time limits.** `ConnectTimeout` (30 s) covers reaching the proxy and its answer, and ends in a `TimeoutException`. The SSH
handshake and login through the proxy come after it and are held to `Limits.AuthenticationTimeout` (120 s), which ends in an
`SshDisconnectedException`. A command given to `SshProxyCommand.Transport` counts as open once it has started, so only the second
limit applies to it.

## What was negotiated

`SshConnection.TransportInfo` holds the key exchange, host key algorithm, ciphers, MACs and compression in each direction,
strict key exchange, the peer's identification string (untrusted text) and the accepted host key and certificate. A rekey
replaces it.

## Cancelling a command

Cancelling `RunAsync`, `RunLinesAsync` or the start of a command sends the signal `TERM` (RFC 4254 §6.9) before the channel is
closed, waiting at most a second to send it. Closing alone leaves the program running. The signal has no reply and a server may
ignore it (OpenSSH's `sshd` 10.6 delivers it to a command without a terminal, observed). A session from `ExecuteAsync` is yours:
call `SignalAsync` yourself.

## Sessions and streams

- The streams are asynchronous only; synchronous reads and writes throw `NotSupportedException`.
- A read returns 0 only after the server sent end of file or closed the channel. When the connection is lost, or closed from this side,
  bytes already received are read first and then reads, writes, flushes and `WaitForExitAsync` throw `SshDisconnectedException`.
- Writes wait for the server's window and the output buffer, and while 256 KiB of packets wait to be written to the transport. Writing after the channel closed normally throws `IOException`.
- Standard output and standard error share one window of `SshLimits.ChannelWindowSize` bytes; see
  `SshCommand.StandardErrorBufferLimit`. Unread output stops the remote command, so a command whose output nobody reads may never exit.
- An operation that has not returned when its session is disposed throws `ObjectDisposedException`, even if the server's close
  has already arrived.
- Disposing standard input sends end of file. Disposing an output stream discards it. Disposing the session closes its channel only;
  the server decides what happens to the process.
- A cancellation token stops the one operation it was given to. A write cancelled part way may have sent some of its bytes.

## Shells and terminals

`OpenShellAsync` starts the user's shell, on a pseudo-terminal when given one; `SshCommand.Terminal` does the same for a command.
`new PtyRequest()` is `xterm`, 80 by 24.
### Keystroke timing

In a session with a pseudo-terminal, the size and time of each packet would show a watcher when each key was struck. So, as
`ssh`'s `ObscureKeystrokeTiming`, and only when the server takes `ping@openssh.com` (`PROTOCOL` section 1.8):

- The first write of at most 220 bytes leaves at once. Further ones wait for the next interval (20 ms,
  `SshClientSettings.KeystrokeInterval`; zero turns it off) and leave together.
- An interval with nothing to carry sends a ping as long as a keystroke, until one to three seconds after the last write. The
  answers are not reported.
- A longer write, such as a paste or a file, leaves at once, after what waited, and ends the pings.
- A resize, a signal or the end of input sends what waits first.

This costs up to one interval of delay and some tens of bytes per interval while someone types. It applies to every channel
with a terminal, also one a program writes to. A server owes nothing beyond answering pings; this library's does.

A refused terminal raises `SshRequestRefusedException` for `pty-req`. On a session, `ResizeAsync` (window-change) and
`SignalAsync` send no reply request; `BreakAsync` (RFC 4335) waits for the answer and throws when the server says no.

`ShellAsync` runs the shell on this process's console and follows `ssh host`, as observed with OpenSSH 10.6:

- A terminal is asked for when standard input is a terminal, also when the output is redirected. Its size is that of standard
  output, else of standard input (on Windows only the output's size is read, so a redirected output there
  means no terminal).
- With redirected input there is no terminal: input is sent to its end, then end of file, and standard output and error stay
  apart.
- A server that refuses the terminal gets a warning on standard error and a shell without one.
- The result is the shell's exit status, or 255 when it ended by a signal or the server sent no status.
- With a terminal the console is raw until the call ends by return, exception, cancellation or a lost connection (which throws),
  and in the cases [terminal.md](terminal.md) lists. All output is written before the call returns.
- There are no `~` escape sequences. A connection that stops answering ends by the keepalive limits, not by a key.

## A program with a command line or a user to ask

`SshConfiguredClient.LoadAsync` does what the one-line calls read, in steps. It takes a configuration file in place of the usual
two, lines that win over the files (as `ssh -o`), and `SshPrompts`: callbacks asked about an unknown host key under
`StrictHostKeyChecking ask`, for the passphrase of an encrypted key once the server accepts it, for a token's PIN, and for
passwords and keyboard-interactive answers. `BatchMode yes` asks nothing. It gives the `SshClientSettings` to connect with, and sets up the
configuration's forwardings on the connection. With `AppliesSessionSettings` the caller takes on `RemoteCommand`, `RequestTTY`,
`SessionType` and `StdinNull`, as the tool does, and calls `RunLocalCommandAsync`; without it `ShellAsync` and `RunAsync` follow
the first four, and a permitted `LocalCommand` is an error. `SshClientSettings.OnBanner` is told a server's login banner, which is
otherwise dropped. `SshConnection.RunOnConsoleAsync` runs a command or a shell on the console, and
`SshConnection.Completion` tells when a connection has ended. The [onessh tool](tool.md) is built on these.

**A callback that waits for a person must return its task at once.** During a login the library calls the host key verifier and
the passphrase, PIN, password and keyboard-interactive callbacks on the task that runs the connection. Until a callback returns
its task, the connect call cannot end, neither at `Limits.AuthenticationTimeout` nor on cancellation. Do a blocking read, such as
`Console.ReadLine`, on another thread: `token => new ValueTask<char[]?>(Task.Run(() => ReadPassphrase()))`, where
`ReadPassphrase` is your own method. When the login ends first, the library stops waiting for that task and cancels the
callback's token; a read already under way goes on until it returns, so a callback that can watch the token should.

**When a connection is lost.** `Completion` succeeds when `DisposeAsync` ended the connection and otherwise faults with an
`SshException`: `SshDisconnectedException` when the server ended it, the transport failed or closed, or keepalives went
unanswered; `SshProtocolException` when the server broke the protocol or stopped reading, or a new key exchange did not finish in
time, which is how a link that has gone silent can show without keepalives. Sessions and their streams get an
`SshDisconnectedException` in all of these cases. Catch `SshException` around `Completion` to catch every one.

## Copying files

See [scp.md](scp.md).

## Collected output

`RunAsync` sends end of file on standard input and holds the output in memory, at most `SshClientSettings.MaxCollectedOutputBytes`
(256 MiB). `RunLinesAsync` holds one line, at most `SshLimits.MaxBufferedBytes`. Passing a limit raises `SshOutputLimitException`.

`RunLinesAsync` has no result to report a failure in: after the last line it raises `SshExitException` unless the command exited
with status zero. That includes a channel closed with neither a status nor a signal, when nobody knows how the command ended. The
exception's result carries the first 64 KiB of standard error. A caller that stops enumerating early gets no
exception.

## Questions from the protocol

The host key is judged with the certificate authority algorithms of the settings, at the time of `SshClientSettings.TimeProvider`,
and the kinds of key already on file are offered first. Passwords and responses are wiped once handed over. Global requests from
the server are refused, apart from its host key announcement (see [known-hosts.md](known-hosts.md)). Channels the server opens are accepted only for remote forwards asked for (see
[forwarding.md](forwarding.md)).

## Time

Every deadline runs on `SshClientSettings.TimeProvider`: opening the transport (`ConnectTimeout`), authentication, rekeying and
keepalives. Closing a connection gives the last bytes two seconds to be written.
