# The server

Three stages around a principal: **authenticate** (one handler over typed attempts, answering with a principal), **authorize**
(an immutable `SshSessionPolicy` per principal) and **serve** (handlers for exec, shell and named subsystems). A server grants
nothing that is not named.

## Authenticators

| Built in | Accepts |
|---|---|
| `SshAuthenticators.AuthorizedKeys` | public keys and certificates listed by an `authorized_keys` file or per-user text; options apply |
| `SshPasswordList` | passwords, kept as Argon2id verifiers (RFC 9106: 64 MiB, 3 passes, 4 lanes; at most 4 verifications at once) |
| `SshAuthenticators.Password` | passwords the application checks |
| `SshAuthenticators.CertificateAuthorities` | user certificates from trusted authorities, with an optional revocation check of the application's |
| `SshAuthenticators.Kerberos` | Kerberos tickets (`gssapi-with-mic`), by realm or by the application's mapping; see [authentication](authentication.md#kerberos) |
| `SshAuthenticators.Any` | what any of several accepts |
| `SshAuthenticators.RevokedKeys` | what another accepts, less the keys and certificates a file revokes ([below](#revoked-keys)) |

- Refusing an unknown user of an `SshPasswordList` costs the same hash as refusing a wrong password. Every verifier of a list has
  the same parameters.
- A custom authenticator must answer unknown and known users alike, and must check a certificate itself (authority, signature,
  type, validity, principals, critical options).
- In a chain of partial successes one credential counts once: a key however it is offered, and any other method once.
- A security key must have seen its user touch it, unless the acceptance says otherwise (`AcceptWithoutTouch`,
  `no-touch-required`).

## Revoked keys

```csharp
ISshAuthenticator users = SshAuthenticators.RevokedKeys(
    "/etc/app/revoked", SshAuthenticators.AuthorizedKeys("/etc/app/authorized_keys"), unreadable: logger.Warn);
```

This is `RevokedKeys` of sshd_config(5). The file is a key revocation list (KRL) or public keys, one a line
([certificates.md](certificates.md)). It applies to public key, certificate and host-based logins, before the wrapped
authenticator is asked; other methods pass through. A certificate is refused when its key, its authority's key or, by a KRL, its
serial number or key ID is revoked.

- While the file is missing, unreadable, over 32 MiB, has a line that is not a key or is a KRL that is not wholly understood,
  every such login is refused, listed or not, as `sshd` does (observed against OpenSSH 10.6). An empty file revokes nothing.
  `unreadable` is told why.
- A change counts within a second, and in the usual cases from the next attempt: the file is read again as soon as it has
  another length or other times, or is another file, as one renamed over it is (told on a current Linux, by
  `/proc/self/fdinfo`). It is opened at every attempt, so
  one that is missing, unreadable or over the limit counts at once. Only a change that keeps the identity, length and times
  can wait for the second to pass. It is parsed only when its content has changed.
- Replace it by renaming a new file over it. A list rewritten in place is, while it is written, empty or cut short; a list cut
  at the end of a line or section is a valid shorter one, and what it lacks can log in.
- Sessions already open are not ended.

## Key queries and the principal's own object

An authenticator is also called for public key queries (`IsSignatureVerified` false), before the client has proved anything.
Open nothing costly for one and leave `SshPrincipal.State` null.

`SshPrincipal.State` carries an object of the application's to the session handlers. It appears in no `ToString`, audit event or
log. A disposable one belongs to the server from the moment the authenticator returns it, and is disposed exactly once on that
connection:

- the one in use, after the connection has ended and its handlers have returned;
- any other (a key query, a failed or refused login, an answer that came after the grace time or the connection), once the client
  has authenticated or the connection ends.

A handler that ignores its cancellation delays the disposal, not the closing of the connection. Return a new object per accepted
attempt: one shared between connections is disposed when the first of them ends.

## Admitting connections

`SshServerSettings.AdmitConnection` is called for each connection within the server limits, before any byte is exchanged, with the
client's address. Null refuses; a returned object is disposed once when the connection has closed. It delays no other connection,
the connection counts as unauthenticated meanwhile, and its time is part of the grace time. A refusal, an exception and running out
of time are audited. A drain or stop cancels its token.

## Connections

Each connection has a random id, the same in `SshConnectionInfo` (given to `AdmitConnection`), on every
`SshAuthenticationAttempt`, on every `SshSessionContext` and in every audit event, including the refusal of a connection over a
limit.

A listener on the IPv6 wildcard (`IPAddress.IPv6Any`) serves IPv4 clients too; one on a specific IPv6 address serves IPv6 only. An
IPv4 client is named by its plain address everywhere (`from=` rules, `AdmitConnection`, audit events, `SSH_CONNECTION`), never as
`::ffff:a.b.c.d`, also when `SshServer.ServeAsync` is given such an address.

`SshServer.ServeAsync` returns once the connection has closed, its handlers have returned and the principals' state is disposed,
as `StopAsync` does.

## Running a server

`SshServer.RunAsync` listens until its token is cancelled, then drains for the given time (30 seconds by default) and returns.
`SshServer.ListenAsync` gives the listener to stop or drain yourself.

`SshHostKey.FromFile(path)` reads a host key and refuses one that group or others can access (not checked on Windows).
`SshHostKey.LoadOrCreate(path)` first writes a new unencrypted Ed25519 key, mode 0600 in directories of mode 0700, when there is
none: written beside and moved into place, never replacing a file.

`WithSubsystem(name, handler)` adds a subsystem; the policy still has to list it.

## Host key announcements

After a client has authenticated, the server tells it the public keys of `HostKeys` and `UpcomingHostKeys` and proves, on request,
that it holds them (`hostkeys-00@openssh.com` and `hostkeys-prove-00@openssh.com`, draft-miller-sshm-hostkey-update). To rotate,
list the new key in `UpcomingHostKeys` long enough for clients that update their known hosts (`UpdateHostKeys`) to learn it, then
move it to `HostKeys`. Such clients also drop keys no longer announced, so keep a key listed while it may be used again, or set
`AnnounceHostKeys` to false. Each key is proved at most once per connection. An RSA proof is signed as the key exchange was
(`rsa-sha2-256` or `-512`, else `-512`); after `ssh-rsa` (SHA-1) RSA keys are not announced.

## `authorized_keys`

sshd(8) AUTHORIZED_KEYS FILE FORMAT. Lines are tried in order; one whose conditions fail does not stop a later one. A line that is
not fully understood grants nothing. A key file is read on each attempt, at most 4 MiB, and a line at most 16 KiB.

Options only narrow the principal's policy. They apply in the order written (`restrict,pty` grants a terminal, `pty,restrict` does
not).

| Option | Effect |
|---|---|
| `restrict` | no port, agent or X11 forwarding, no terminal |
| `no-port-forwarding`, `port-forwarding` | TCP and Unix socket forwarding off, or on again |
| `no-agent-forwarding`, `no-X11-forwarding`, `no-pty` and their opposites | as named |
| `command="…"` | runs instead of what was asked, which the policy must still grant, and only for a principal that may run commands (`AllowExec` or `AllowShell`); a forced `scp` under an `Scp` grant needs only that grant. Only `\"` is an escape |
| `from="…"` | patterns and CIDR blocks matched against the client's address; host names are never looked up (`UseDNS no`) |
| `expiry-time="…"` | refused from that time on; local time unless it ends in `Z` |
| `permitopen="host:port"` | TCP forwarding only to these; literal hosts, or `*`. Closes Unix socket forwarding in that direction |
| `permitlisten="[host:]port"` | the same for listening; host patterns allowed |
| `environment="NAME=value"` | set only where the policy's `AcceptEnvironment` names the variable; the policy's own value wins |
| `cert-authority` | the key signs certificates; it does not authenticate itself |
| `principals="…"` | on a `cert-authority` line: the certificate must list one of these instead of the user name |
| `no-touch-required`, `verify-required` | security key flags; a certificate must carry `no-touch-required` too |
| `user-rc`, `no-user-rc`, `tunnel=` | accepted; nothing here runs a user rc file or opens a tunnel |

Every option above is exercised by a real login with `ssh` 10.6 in the tests, except the security key ones, which need a key
device. An option can only take away: `port-forwarding`, `pty` and `agent-forwarding` lift an earlier `restrict` or `no-*` on the
same line, never what the principal's policy refuses. `restrict` does not stop `scp`, which is a command.

A certificate must list a principal; one without any is good for nobody. Its `force-command` and `source-address` critical options
apply, an unknown critical option refuses it, and the permissions it does not carry (`permit-pty`, `permit-port-forwarding`, …) are
not granted. A forced command in both the certificate and the line must be the same.

Only LF ends a line; a CR before it is dropped. Every other character, a lone CR and Unicode line separators included, belongs to
the line it is in, so nothing in a comment or a quoted value starts another key. Fields are separated by space and tab only, and
what follows a NUL is not read.

Observed against OpenSSH 10.6 with test keys on a loopback `sshd`: an unknown option, an unquoted value, a second `command=`,
`from=` or `principals=`, a CIDR block with host bits set, `principals=` without `cert-authority`, and port 0 in `permitopen=`
each void the line; any passed `expiry-time=` refuses; the first `environment=` of a name wins; `permitopen=` compares hosts
literally and case-sensitively, with only a lone `*` as a wildcard; `permitlisten=` matches host patterns; `permitopen=`,
`restrict` and `no-port-forwarding` also refuse Unix socket forwarding.

Differences: host patterns of forward rules are matched by the protocol core without regard to case (see
[connection.md](connection.md)); two different forced commands from a policy and a key leave nothing that may run. A `from=` or
`source-address` list with white space in it is refused whole. `sshd` keeps the space as part of the item, so in
`from="127.0.0.*, !127.0.0.1"` the exclusion matches nothing and 127.0.0.1 is let in (observed against OpenSSH 10.6).

## Limits across connections

| Limit | Default |
|---|---|
| Connections (`MaxConnections`) | 1024 |
| Unauthenticated connections: refused at random from 10 (30 %), always at 100 (`MaxStartups 10:30:100`) | |
| Unauthenticated connections from one source (IPv4 address or IPv6 /64): 9, one fewer than where the random refusal starts | `MaxStartupsPerSource`; 0 turns it off, for clients that share an address behind a proxy or NAT |
| Sessions per principal (`MaxSessionsPerPrincipal`) | 64 |

The limit per source keeps one source from shutting the others out. Several can still do it together: with the defaults, two
sources reach the random refusal and twelve hold all 100 places, until the grace time ends their connections. Where that matters,
raise `MaxStartupsBegin` and `MaxStartupsFull`, and set `MaxStartupsPerSource` yourself: left unset, it rises with
`MaxStartupsBegin`.

They count everything served with one `SshServerSettings` instance. Per-connection limits, the authentication grace time and the
attempt limit are `SshLimits`. Failed logins are counted per connection only, and no account is ever locked; see
[authentication](authentication.md#limits).

The listener goes on accepting after errors that concern one connection or a passing shortage of descriptors or memory, pausing
up to 100 ms when they keep coming. `Completion` faults only when the listening socket itself is unusable.

## Sessions

A refused shell or command (by the policy, a limit, a drain or the lack of a handler) is answered with a failure and the channel
is then closed, so that no client is left waiting; a client that asked for no reply only sees the close. The connection stays. A
refused subsystem, terminal or environment variable leaves the channel open ([connection.md](connection.md#server-policy)).

A handler gets the principal, the command as bytes (and, under a forced command, the original), the accepted environment, the
terminal and three streams. The streams are asynchronous only. Disposing standard output sends end of file. The returned number is
the exit status; an exception ends the session with status 255 and its type, not its message, in the audit event. The token is
cancelled when the channel or the connection goes, and handlers run apart from the connection, so a slow one holds nothing else up.

What a handler reads from standard input:

| The client | A read returns |
|---|---|
| sends end of file | what arrived, then 0, also if the connection is lost later |
| closes the channel without end of file | what arrived, then 0; the token is cancelled, so a read given it may throw instead |
| is cut off (connection lost) | never 0: `SshDisconnectedException` after what arrived, or `OperationCanceledException` when given the token |

`StopAsync` closes every connection and waits for handlers. `DrainAsync` takes no new sessions and disconnects each connection when
its last session ends; cancelling it closes the rest.

A drain waits, after a program has ended, for the client to close its channel, which it does once it has taken the output: a client
disconnected earlier reports a failure. A client that does not close is disconnected after 10 seconds.

## Shells and commands

`settings.WithProcesses()` serves shell and exec sessions with real processes; `SshSessionHandlers.Process(backend)` is the same
handler for one of the two, or over a backend with its own shell, environment and directory (see [terminal.md](terminal.md)).
Processes run as the user of the server's process. The policy still grants the shell, commands and the terminal one by one.

- With a terminal the process gets the size asked for, and later window changes. Signals the client sends go to it, and an exit by
  signal is answered with `exit-signal`. A handler of your own reports one with `SshSessionContext.ReportExitSignal`.
- Window changes and signals that arrive before a handler has subscribed are kept: the last size, and the first 16 signals.
- Closing the channel or losing the connection ends everything the session started, apart from processes that made a session of
  their own.
- Each start and end of a process is audited (`SshProcessAudit`), besides the session.

A session's variables are, each replacing the ones before it: the client's that `AcceptEnvironment` names, the backend's base
environment (`HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`), the policy's, and the server's `SSH_CONNECTION`, `SSH_CLIENT`, under a
forced command `SSH_ORIGINAL_COMMAND`, and with X11 forwarding `DISPLAY` and `XAUTHORITY`. `TERM` is the terminal request's unless the policy sets it. The client can never set the
`SSH_` names above or `SSH_TTY` (which is not set). The connection's addresses are known only to a listening server, not over
`SshServer.ServeAsync`. On Windows variable names are compared without regard to case, as the system does.

A client's terminal is at most 2048 columns by 2048 rows, whatever it asks for when the terminal is requested or resized.

Accepting a variable such as `LD_PRELOAD`, `BASH_ENV` or `ENV` lets the client run code of its own, also under a forced command:
name the variables a principal needs rather than `*`.

On macOS the behaviour is the same. On Windows commands run under `cmd.exe` and must be UTF-8, the only signal is `KILL`, and no
exit is reported as a signal.

## Copying files (`scp`)

`SshSessionPolicy.Scp = new SshScpGrant("/srv/files") { Read = true, Write = true }` serves `scp -O` (the classic protocol, see
[scp.md](scp.md)) in both directions, directories included, without a shell or an `scp` program. It needs no `AllowExec`. When a
policy has this, every `scp -t` or `scp -f` command is served this way and never reaches the exec handler; without it, such a
command is an ordinary one. A forced `command="scp -f name"` is served the same way. `scp` without `-O` uses SFTP, which is a
subsystem of the application's.

- The root is both `/` and the home of the client: `file`, `/file` and `~/file` are the same. `..` is refused. Symbolic links
  below the root are neither followed nor replaced, so a download of a tree leaves them out, with an error.
- Each name is opened relative to its open directory, so a tree that changes during a transfer cannot lead it out. A directory
  that something else moves elsewhere while it is being written takes the upload with it.
- The command line is split as a POSIX shell quotes, and nothing is expanded: wildcards and variables are literal.
- An upload has its final name only when complete. A file is written beside its destination as `.onessh-….part` and renamed; a
  new directory tree gets its name when the whole tree has arrived. Files that arrived whole in an existing directory stay. What
  was not completed is removed, also when the client disappears; a killed server process leaves `.part` files.
- A new file gets the sender's mode less the umask, an existing one keeps its own, `-p` applies the sender's mode and times;
  set-user-ID, set-group-ID and sticky bits are never taken.
- `MaxBytes` (64 GiB), `MaxEntries` (100,000) and `MaxDepth` (64) bound one transfer. Disk quotas are the system's.
- Client errors name no path of the server. As with `sshd`, `ssh`'s `scp` refuses a recursive download of the root itself (`.`):
  ask for a directory below it.
- Linux (x86, x64, Arm) and macOS behave alike. On Windows and other processors such a command is refused.

## Forwarding

`ssh -L`, `-D`, `-W` and jump hosts (`direct-tcpip`, `direct-streamlocal@openssh.com`) and `ssh -R` (`tcpip-forward`, including port 0,
and `streamlocal-forward@openssh.com`, with their cancellations) are served as far as the principal's policy grants them: see
`LocalForwarding`, `RemoteForwarding`, `LocalStreamForwarding`, `RemoteStreamForwarding` and `AllowGatewayPorts`. The policy is
matched against the name, address or path exactly as sent, before anything is resolved or opened.

**Names.** A grant for a name says nothing about what the name resolves to, which its owner decides. Once resolved, the server
connects to a public address; to a loopback, link-local, private or other special-purpose address, or one of the host's own
interfaces, only when

- a rule also grants that address as written (`new SshForwardRule("10.0.0.5", 5432)`, or a `*` rule), or
- the name is `localhost` and the address loopback, or
- the rule that grants the name has `AllowNonPublicAddresses`: for names whose owner you trust, such as hosts of your own network.

Without one of these, a jump host inside a private network needs `AllowNonPublicAddresses` on its rules for internal names.

**What a client learns.** A destination the policy does not grant is refused as `administratively prohibited`. Every other failure,
including a name whose addresses are all refused, is `connect failed` with that text; the audit event has the reason.

**Listeners.** Without `AllowGatewayPorts`, every TCP listener is on loopback, whatever was asked for. With it, the address asked for
is used (empty or `*`: all addresses); names other than `localhost` are refused. A port below 1024 needs the server process to be
allowed to bind it, and a rule without a port grants those too. A Unix socket is created with mode 0600, never replaces an existing
file (a socket left behind by a crash must be removed by hand) and is removed when the listener ends. Path grants follow symbolic
links: do not grant a directory in which the principal can create them.

**Ending.** Listeners end on cancellation, on drain and with the connection; forwarded connections end with their channel or the
connection. What a channel the client closed still holds goes on to the socket for as long as the socket takes some of it within
10 minutes; a full socket takes more only in large steps, so a reader needs a few kilobytes a second. Once the server is told to
stop, all of it has 10 seconds. After that the socket is cut. When the connection is lost or the server stops, TCP sockets are reset, so that a cut-off stream is not taken for a
complete one (a Unix socket has no reset; on macOS none is sent either, because a peer that is reading can miss it and wait for
ever, so there a cut connection looks like a normal end). A drain does not wait for forwarded connections.

| Limit | Default |
|---|---|
| Listeners per connection (`MaxListenersPerConnection`) | 16 |
| Listeners per principal (`MaxListenersPerPrincipal`) | 64 |
| Connecting a forward (`ForwardConnectTimeout`) | 30 s |
| Forwarded connections per connection | twice the channel limit (`SshLimits.MaxChannels`, 64), closing ones included |

A forwarded connection counts until its socket is closed, which can be up to 10 seconds after its channel while the last bytes are
still being written. Open ones are held to the channel limit, so a client that closes one and opens another is not refused. At
twice the limit, which takes that many still being written, a new one is refused (the client sees a channel open failure, resource
shortage; a connection to a remote forward is cut) and nothing already open is cut short.

Each listener and forwarded connection is audited when it opens and when it ends (`SshForwardAudit`), each refusal as
`SshRefusalAudit`. On macOS forwarding is the same. On Windows the server does not listen on Unix sockets, which it cannot restrict
to their user there.

## Agent forwarding

With `AllowAgentForwarding`, `ssh -A` gives the session a Unix socket named by `SSH_AUTH_SOCK`; each connection to it is relayed
to the client's agent. The socket (mode 0600) is in a new directory only the server's user can enter (mode 0700) under the
system's temporary directory, and both are removed when the session's program ends, the channel closes or the connection is lost.
A killed server process leaves them behind.

Permissions separate users, not principals: all processes started here run as the server's user, so any principal that can run
one can reach another's agent while it is forwarded. Under `ssh -A` to a server shared this way, the client trusts all of them.
The request and its end are audited (`SshForwardAudit`). On Windows the request is refused.

## X11 forwarding

With `AllowX11Forwarding`, a session that asks (`ssh -X` or `-Y`; RFC 4254 section 6.3) gets a display of its own. It is off by
default, and `no-X11-forwarding` or `restrict` in `authorized_keys` takes it away.

- The server listens on loopback only, TCP port 6000 + n, with n the first free number from `X11DisplayOffset` (default 10).
  There is no option to listen elsewhere.
- The session's program gets `DISPLAY=localhost:n.screen` and `XAUTHORITY`, naming a new file that holds the client's cookie.
  The file (mode 0600) is in a new directory only the server's user can enter (mode 0700). No `xauth` program is run and the
  user's `~/.Xauthority` is not touched. A client's own `DISPLAY` and `XAUTHORITY` variables are dropped, forwarding or not.
  The file is removed with the session. A server that is killed leaves it behind, in a small folder of its own
  (`onessh-x11-*`, open to its owner only) in the temporary directory.
- Each connection to the port becomes an `x11` channel to the client, which checks the cookie. At most 32 are open at once for
  an SSH connection. A request for a single connection closes every connection after the first.
- The protocol name, cookie (hexadecimal, bounded) and screen number (0 to 255) of a request are checked before use.
- The port, the file, and the X connections go when the session's program ends, the channel closes or the SSH connection is
  lost. A killed server process leaves the file behind.
- Each session's display counts toward `MaxListenersPerPrincipal`, and is audited as a forward.

Any local user of the server's machine can connect to the port, and is stopped only by the cookie. All processes started here
run as the server's user, so a principal that can run one can read another's cookie: principals that share a server share
their displays. A program that reaches a forwarded display can read its user's keystrokes; grant this only where that is
acceptable to the clients. On Windows the request is refused.

## Audit events

Each key exchange with what it agreed (`SshKeyExchangeAudit`, before login and at every rekey; a session handler has the same
as `SshSessionContext.Transport`), attempts and their results (including those the protocol core refuses itself), the policy granted (environment values left out),
session and process start and end, forwards opened and closed, and refusals. A connection refused for want of a common algorithm, and a login attempt with a legacy signature algorithm, name the
setting that would accept the client ([algorithms.md](algorithms.md)). No password, key or environment value is recorded. A command line is recorded as sent.

## With `ssh`

What `ssh` of OpenSSH 10.6 reports when the server refuses (observed on loopback):

| Refusal | `ssh` says |
|---|---|
| key not listed, wrong password | `Permission denied (publickey,password).` |
| attempts exhausted | `Received disconnect ... :14: too many authentication failures` |
| grace time expired | `Received disconnect ... :11: authentication timed out` |
| command the policy does not grant | `exec request failed on channel 0` |
| subsystem not listed | `subsystem request failed on channel 0` |
| destination not granted (`-L`, `-D`, `-W`) | `open failed: administratively prohibited` |
| destination that cannot be had | `open failed: connect failed` |
| listener not granted or not possible (`-R`) | `remote port forwarding failed` |
