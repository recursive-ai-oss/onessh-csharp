# ssh_config

`SshConfig.ResolveAsync` reads OpenSSH client configuration, ssh_config(5), for one destination and returns what it asks for. It
opens no connection. The one-line `Ssh.*` calls resolve the user's and the system's files with it; [client.md](client.md) says
what they do with the result.

The reference is ssh_config(5) and ssh(1) of OpenSSH 10.6. Statements marked "observed" were settled by running that release; the
files under `testdata/ssh-config` hold what `ssh -G` reported for a set of configurations, and the tests compare.

## Inputs

Everything comes from `SshConfigRequest`: the destination, the files in reading order, the local user, home and host, an
environment lookup, the command, session type and tag, the local addresses, the algorithm sets, and a callback for `Match exec`.
Only the named files and those they include are read. The low-level `SshConnection` reads none.

## Syntax

- One `keyword value` or `keyword=value` per line; keywords without regard to case. `#` starts a comment at the start of a line
  or of an argument; inside an argument it is an ordinary character.
- Single and double quotes group. A backslash escapes a quote, a backslash and, outside quotes, a space; before anything else it
  is kept (observed).
- `ProxyCommand`, `ProxyJump`, `RemoteCommand`, `LocalCommand` and `KnownHostsCommand` take the rest of the line as it is,
  quotes and `#` included (observed).
- Every line is checked, in blocks that apply and blocks that do not. An unknown keyword or a bad value is an error naming the
  file and line, unless an `IgnoreUnknown` obtained earlier matches the keyword.

## Order and blocks

The first value obtained for a keyword wins. `IdentityFile`, `CertificateFile`, the forwardings and `SendEnv` add up;
`IdentityFile`, `CertificateFile` and forwardings drop exact repeats. The caller's user and port win over the files.

- `Host` patterns are compared with the host as the caller wrote it, with case (observed).
- `Match` supports `all`, `canonical`, `final`, `host`, `originalhost`, `user`, `localuser`, `exec`, `localnetwork`, `tagged`,
  `command`, `sessiontype` and `version`, each negatable with `!`, written `criterion value` or `criterion=value`. `host` and
  `originalhost` ignore case; the others do not (observed). `version` is compared with `OpenSSH_10.6` unless the request says
  otherwise.
- A `Match` that names `final` (not negated) causes a second pass over the files, in which `canonical` and `final` are true and
  `Host` is compared with the resolved host name (observed). `SendEnv` lines that apply in both passes are sent twice, as ssh
  does.
- `Include` takes glob(7) patterns, tokens, `${NAME}` and, in a user's file, `~`. Relative paths are under `~/.ssh` for a
  user's file and the system directory for the system's. A file included from a block that does not apply applies nowhere
  inside. At most 16 levels, 1024 files and 16 Mi characters in all; a file is at most 1 MiB.
- A pattern that matches nothing, and a directory, include nothing.

## Tokens and variables

Tokens are those ssh_config(5) TOKENS lists for each keyword; `${NAME}` is read where ENVIRONMENT VARIABLES says, and also in
`User`, `SetEnv` and `ForwardAgent` paths (observed). An unknown token or an unset variable is an error. `%j` is the host of the
last `ProxyJump` hop (observed). `Hostname` is expanded as it is read, because later `Match` lines see it; other values are
expanded after the last file.

A host name is written in lower case unless it has a `:` or `%`. A string that .NET reads as an IP address, in any spelling
(`127.1`, `0x7f.1`, `2130706433`, a dotted address with a final dot, `0:0:0:0:0:0:0:1`), is that address: it is written in the
usual form, and `known_hosts`, certificates, pins and the connection all use it. `Host` lines still match what was typed, as
with ssh. A scope (`%zone`) is kept on a link-local IPv6 address only, where it is a number or an interface's name (of this
machine, or short and without a dot other than before a number, for a jump host or proxy to reach); a number on any other
address is dropped; anything else, such as `::1%example.com` or `::1%lo`, is refused. One pair of brackets around an IPv6 address is taken off (ssh
10.6 does not resolve such a name); other brackets, control characters and a NUL in a line are refused. ssh 10.6 was observed to connect to
`::1%1` and to refuse `::1%lo`.

## Algorithm lists

`Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms` and
`CASignatureAlgorithms` replace the request's set, or change it with `+` (append), `-` (remove, with patterns) or `^` (move to
the front). Signature lists take patterns everywhere; the others only after `-`. The sets are this library's (see
[algorithms.md](algorithms.md)), which unlike ssh's leave SHA-1 MACs out by default.

A name nothing knows is an error, as in ssh. A name ssh knows and this library does not, or that this build cannot run, is
listed in `UnsupportedAlgorithms`; if a list leaves nothing this build can offer, that is an error.

## Hostile names

A destination may come from an address nobody read, so two checks apply.

- At entry, `ArgumentException`: a host name that starts with `-` or `~`, is `.` or `..`, or has white space, control
  characters or any of `` ' " ` $ \ ; & < > | ( ) { } [ ] * ? / # , @ ! ``; a user name that starts with `-`, has `-` after white
  space, control characters or any of `` ' " ` $ \ ; & < > | ( ) { } ``. This refuses everything ssh refuses (observed), and more
  for hosts.
- When a token puts a host, alias, jump or user name into a command (`ProxyCommand`, `Match exec`, `ProxyJump`,
  `RemoteCommand`, `LocalCommand`, `KnownHostsCommand`), only letters, digits, `. - _`, then `:` and (not on Windows) `%` for
  hosts or `@ +` for users are allowed, and no leading `-`. This applies to names set by a file as well, so `%r` cannot carry a
  user such as `DOMAIN\name` into a command. `KnownHostsCommand`'s `%H` is held to the rule for hosts, although no shell reads
  it. On Windows the letters U+02B0 to U+02FF are refused too, which a program may read as quotes.
- Tokens in paths may not add a `/` or be `.` or `..`, and in `Include` may not add wildcards. On Windows they may not add a `\`
  or a `:` (other than in an IPv6 address), be only dots and spaces, or be `..` followed by spaces.

## Commands

Resolution runs nothing by itself. `ProxyCommand` is returned, not run. A `Match exec` that can affect the result is passed to
`SshConfigRequest.RunMatchCommand`; without one it is an error. It is not called when an earlier criterion of the line already
failed, nor inside a file included from a block that does not apply.

`SshConfig.RunShellCommandAsync` runs it as ssh does, with the user's shell. The one-line calls use it for the user's and the
system's files.

## File permissions

On Unix a user's file, and every included file, must belong to the user or root and be writable by its owner only. The
system's file is not checked (observed). `SshConfigFile.CheckPermissions` changes that for a named file, as `ssh -F` does not
check. Windows access lists are not checked.

## Keywords

**Applied**: resolved and reported, for the client to act on. A client that cannot act on one must say so, not ignore it.

`AddressFamily`, `BatchMode`, `BindAddress`, `BindInterface`, `CanonicalDomains`, `CanonicalizeFallbackLocal`,
`CanonicalizeHostname`, `CanonicalizeMaxDots`, `CanonicalizePermittedCNAMEs`, `CASignatureAlgorithms`, `CertificateFile`,
`ChannelTimeout`, `CheckHostIP`, `Ciphers`, `ClearAllForwardings`, `Compression`, `ConnectionAttempts`, `ConnectTimeout`,
`DynamicForward`, `ExitOnForwardFailure`, `ForkAfterAuthentication`, `ForwardAgent`, `ForwardX11`, `ForwardX11Timeout`,
`ForwardX11Trusted`, `GatewayPorts`, `GlobalKnownHostsFile`, `GSSAPIAuthentication`, `GSSAPIDelegateCredentials`,
`HashKnownHosts`, `Host`, `HostbasedAcceptedAlgorithms`, `HostbasedAuthentication`, `HostKeyAlgorithms`, `HostKeyAlias`,
`Hostname`, `IdentitiesOnly`, `IdentityAgent`, `IdentityFile`, `IgnoreUnknown`, `Include`, `KbdInteractiveAuthentication`,
`KexAlgorithms`, `KnownHostsCommand`, `LocalCommand`, `LocalForward`, `MACs`, `Match`, `NumberOfPasswordPrompts`,
`ObscureKeystrokeTiming`, `PasswordAuthentication`, `PermitLocalCommand`, `PermitRemoteOpen`, `PKCS11Provider`, `Port`,
`PreferredAuthentications`, `ProxyCommand`, `ProxyJump`, `PubkeyAcceptedAlgorithms`, `PubkeyAuthentication`, `RekeyLimit`,
`RemoteCommand`, `RemoteForward`, `RequestTTY`, `RequiredRSASize`, `RevokedHostKeys`, `SecurityKeyProvider`, `SendEnv`,
`ServerAliveCountMax`, `ServerAliveInterval`, `SessionType`, `SetEnv`, `StdinNull`, `StreamLocalBindMask`,
`StreamLocalBindUnlink`, `StrictHostKeyChecking`, `Tag`, `TCPKeepAlive`, `UpdateHostKeys`, `User`, `UserKnownHostsFile`,
`XAuthLocation`.

`ForwardAgent yes` without an agent, or with a server that refuses, runs the command without one.

**Accepted without effect**: kept in `Settings` and otherwise ignored; only their presence of an argument is checked.

`AddKeysToAgent`, `ControlMaster`, `ControlPath`, `ControlPersist`, `EnableEscapeCommandline`, `EnableSSHKeysign`,
`EscapeChar`, `FingerprintHash`, `IPQoS`, `KbdInteractiveDevices`, `LogLevel`, `LogVerbose`,
`NoHostAuthenticationForLocalhost`, `SyslogFacility`, `TunnelDevice`, `VerifyHostKeyDNS`, `VersionAddendum`,
`VisualHostKey`, `WarnWeakCrypto`.

None of these can make a connection less safe than the file asks for. Four deserve a word:

- `NoHostAuthenticationForLocalhost`: the host key of a server on loopback is checked like any other.
- `VerifyHostKeyDNS`: DNS is not asked for host keys, so none is trusted from there; `known_hosts` decides. Setting it still
  turns the default of `UpdateHostKeys` to `no`.
- `ControlMaster` (with `ControlPath` and `ControlPersist`): connections are not shared between processes. Each call opens and
  authenticates its own, and no control socket is made or used.
- `WarnWeakCrypto`: no warning about a weak choice of algorithm is printed, whatever its value.

Also without effect: the names ssh still accepts and ignores (`Protocol`, `Cipher`, `UseRoaming` and the like), and the GSSAPI
key exchange keywords some distributions add to their system file (`GSSAPIKeyExchange`, `GSSAPIKexAlgorithms` and the like),
which OpenSSH's own release refuses.

Older names are read as their current ones: `KeepAlive`, `ChallengeResponseAuthentication`, `SkeyAuthentication`,
`TISAuthentication`, `DSAAuthentication`, `SmartcardDevice`, `IdentityFile2`, `PubkeyAcceptedKeyTypes`, `HostbasedKeyTypes`.

**Refused**: an error naming the file and line when the value that wins asks for something, because ignoring it would weaken
what the file asks for.

| Keyword | Refused unless |
|---|---|
| `ProxyUseFdpass` | `no` |
| `RefuseConnection` | never accepted; the message carries its text |

A client also refuses these, naming the file and line where there is one, when it connects (a copy, and a jump host, pass over
what concerns a session or a forwarding):

| Keyword | Refused |
|---|---|
| `Tunnel` | unless `no` |
| `PubkeyAuthentication` | `unbound` |
| `BindInterface` | an interface that does not exist or has no address, and a platform that cannot list them |
| `RemoteForward` | port 0 from calls that cannot report the port; a path without a destination |
| `LocalCommand` | with `PermitLocalCommand yes`, from `SshConfiguredClient` without `AppliesSessionSettings` |

The session keywords refuse some calls; see below. `ForwardX11 yes` without `ForwardX11Trusted yes` is not an error (see X11).

## Names

`CanonicalizeHostname` with `CanonicalDomains`, `CanonicalizeMaxDots`, `CanonicalizeFallbackLocal` and
`CanonicalizePermittedCNAMEs` rewrites the host name, and the files are then read a second time, in which `Match canonical` and
`final` are true and `Host` is compared with the new name. As observed:

- A literal address is left alone, and so, with `yes`, is a destination reached through `ProxyCommand` or `ProxyJump`;
  `always` canonicalizes there too.
- A name with no more dots than `CanonicalizeMaxDots` is looked up under each domain in turn, as `name.domain.`. One with more
  gets no suffix, though CNAME rules still apply to it.
- When no domain has it, `CanonicalizeFallbackLocal yes` keeps the name as it is, and `no` is an error.
- A CNAME is followed only when the name and its target match a rule of `CanonicalizePermittedCNAMEs`. A target with other
  characters than letters, digits, `-`, `_` and `.` is an error.

Names are looked up through `SshConfigRequest.LookupHostName` (the system resolver for the one-line calls). A request without
one that needs a lookup is an error.

## Session keywords

| Keyword | `Ssh.RunAsync`, `RunLinesAsync`, the same on a connection | `ShellAsync` | `onessh` |
|---|---|---|---|
| `RemoteCommand` | an error | run in place of the shell | run when no command is given; an error with one |
| `RequestTTY` | `force` asks for a terminal | as `ssh host` | as `ssh`; `-t`, `-T` win |
| `SessionType subsystem` | the command is the subsystem's name | an error | the command is the subsystem's name |
| `SessionType none` | an error | an error | no session, only the forwardings |
| `StdinNull yes` | no input is sent anyway | no input is read | no input is read |
| `ForkAfterAuthentication yes` | as `StdinNull` | as `StdinNull` | as `StdinNull`, with a warning |

A library cannot go to the background, and neither can the tool: `ForkAfterAuthentication` only stops input from being read.
`ExecuteAsync` and the `Open*` calls do what they are told: a `RemoteCommand` in the file is **not** run by `ExecuteAsync`, and
`RequestTTY` and `SessionType` do not change it. Copies ignore all of these. These errors are reported after the connection is
made.

## LocalCommand

It runs only under `PermitLocalCommand yes`, once the connection is made and its forwardings are set up, with the user's shell
(`$SHELL -c`; `cmd.exe` on Windows). Its exit status is ignored. It never runs for copies or jump hosts. The tool gives it its
own standard input, as `ssh` does; the one-line calls give it none. A program using `SshConfiguredClient` sets
`AppliesSessionSettings` and calls `RunLocalCommandAsync`.

## ChannelTimeout

A channel with no data either way for the given time is closed, and its reader gets `SshChannelTimeoutException`; the
connection goes on. Entries are `type=interval`; the types are those ssh_config(5) lists, with `*` wildcards, and the first
entry that matches wins. A session is matched as `session` when it opens and again as `session:shell`, `session:command` or
`session:subsystem:name`, which replaces the first only where an entry matches. `global` is matched by that exact word: after
so long without data on any channel, all are closed. Types are compared with case. Keepalives and the pings of keystroke
timing are not data.

## BindInterface

The connection is made from an address of the named interface; the system's routing still chooses the way. `BindAddress` wins
when both are set.

## KnownHostsCommand

The command's output is read as `known_hosts` lines in addition to the files', for judging the key and for ordering the host key
algorithms. It is split into words as written, without a shell, and then each word has its tokens expanded; the program's path
must be absolute. A command that cannot be started, exits with a status other than zero, takes more than 30 seconds or writes
more than 4 MiB ends the connection, whatever the files say. Nothing it prints is written to a file.

## CheckHostIP

With `yes`, the address connected to is looked up beside the name. A trusted key is added, on a line of its own, under an
address that has none. A different key on file for the address refuses the connection unless `StrictHostKeyChecking` is `no`,
and a key revoked for the address always does. Loopback addresses, a host given as an address, certificates and connections
through `ProxyCommand`, `ProxyJump` or a caller's transport are not checked. Host key rotation is not applied to a connection
whose address is checked. This is stricter than `ssh` in that no line is recorded for a name the address contradicts.

## Host keys and sockets

- `RevokedHostKeys`: one or more files, each a key revocation list (KRL) or a list of public keys, one a line, with `#`
  comments. A revoked key is refused before anything else is asked. A host certificate is refused for its own key, its
  authority's key, or, by a KRL, its serial number or key ID. A file that is missing, unreadable, over 32 MiB, has a line that
  is not a key or is a KRL that is not wholly understood refuses every host, as ssh does (observed against OpenSSH 10.6).
  A signature on a KRL is not checked. A change to the file counts within a second, as described for
  [the server's list](server.md#revoked-keys).
- `HostKeyAlias` is the whole name looked up and written, without a port (observed).
- `RequiredRSASize` raises the floor of 1024 bits for the server's key and the user's.
- `StreamLocalBindMask` and `StreamLocalBindUnlink` apply to a `LocalForward` that listens on a Unix socket: its mode is 0777
  without the mask's bits, and with `yes` a file or link at the path is removed first, as ssh does; a directory is not.
- `ObscureKeystrokeTiming`: `yes`, `no` or `interval:` and 1 to 1000 milliseconds (see [client.md](client.md#keystroke-timing)).

## X11

`ForwardX11 yes` together with `ForwardX11Trusted yes` lends the display named by `DISPLAY`, with its cookie from `XAUTHORITY`
or `~/.Xauthority`, to commands and shells (see [forwarding.md](forwarding.md)). `ForwardX11 yes` without
`ForwardX11Trusted` asks for restricted forwarding, which is not offered: the connection is made and no display is lent. No
display, or a server that refuses, never fails a connection. `ForwardX11Timeout` concerns restricted forwarding only and
`XAuthLocation` is not used, as `xauth` is never run. Some systems set `ForwardX11Trusted yes` in their own `ssh_config`.

## Other differences from ssh

Each is stricter or affects only unusual input: times with decimals are refused; a `ProxyJump` hop may not start with `-`, and
`ssh://[address]:port` is accepted there; `Match localnetwork` without known local addresses is an error; `~name` for another
user needs `SshConfigRequest.UserHomeDirectory`.
