# The `onessh` tool

`dotnet tool install --global RecursiveAI.OneSsh.Cli` installs `onessh`: an SSH client used like `ssh`, `scp` and `ssh-keyscan`,
and a server for the user who starts it. It reads what `ssh` reads: `ssh_config`, `known_hosts`, identity files and the
ssh-agent ([client.md](client.md), [ssh-config.md](ssh-config.md)).

An option is either listed here and means what it means to OpenSSH, or is an error. Nothing is silently ignored.

## `onessh [options] [user@]host [command [argument ...]]`

The destination is `[user@]host` or `ssh://[user@]host[:port]`. Options may come before or after it; the command starts at the
next word, and everything from there is the command's. A first argument of `scp`, `keyscan`, `keygen` or `serve` names a subcommand; write
`user@serve` for a host of that name.

| Option | Meaning |
|---|---|
| `-p port`, `-l user` | As `ssh`: the first one given wins, a user or port in the destination included |
| `-i file` | An identity file; may be repeated |
| `-F file` | Read this configuration file only; `none` reads no file |
| `-o Keyword=value` | A configuration line that wins over the files. It applies to the destination, not to jump hosts |
| `-J hops` | Jump hosts, as `ProxyJump` |
| `-I module` | Offer the keys of a PKCS #11 module's tokens, as `PKCS11Provider` |
| `-Y`, `-x`, `-X` | Lend the display of `DISPLAY` to the session (trusted X11 forwarding), or do not; `-X`, restricted forwarding, is not offered: it warns and lends nothing. The last one given wins, over `ForwardX11` too |
| `-A`, `-a` | Forward the agent of `SSH_AUTH_SOCK`, or do not; the last one given wins, over `ForwardAgent` too |
| `-L [bind:]port:host:hostport` | Forward a local port; either side may be a socket path |
| `-R [bind:]port:host:hostport` | Forward a port of the server; port 0 lets the server choose, and it is printed |
| `-R [bind:]port` | A SOCKS proxy on the server that connects from here; `-o PermitRemoteOpen=...` limits where |
| `-D [bind:]port` | A SOCKS proxy |
| `-N` | No command and no shell, only the forwardings |
| `-t`, `-T` | Ask for a terminal, or never; `-tt` asks even when standard input is not a terminal |
| `-v` | Say what was resolved, which keys are offered and how the command ended |
| `-h`, `-V` | Usage, version |

The server's login banner goes to standard error, with its control characters replaced; `LogLevel` `ERROR`, `FATAL` or `QUIET`
hides it. `RemoteCommand` is run when no command is given, and is an error with one. A shell gets a terminal when standard input
is one, a command (`RemoteCommand` too) only with `-t` or `RequestTTY`; `-t`, `-T` win over `RequestTTY`. The exit status is the remote command's; it is
**255** when `onessh` itself fails, or when the command ended by a signal or reported no status.

`SessionType`, `StdinNull` and a permitted `LocalCommand` are followed as `ssh` does. `onessh` cannot go to the background:
under `ForkAfterAuthentication` it warns, reads no input and stays.

## Questions

Where ssh would run the program `SSH_ASKPASS` names ([client.md](client.md#ssh_askpass)), it is asked instead. Otherwise
questions are asked on the controlling terminal (`/dev/tty`; on Windows the console, when input and output are not redirected),
so they work with standard input and output redirected. Without a terminal, or with `BatchMode yes`, nothing is asked and the
connection fails with what to do.

- **Unknown host key** (`StrictHostKeyChecking ask`, the default): the fingerprint is shown; `yes` or the fingerprint records
  the key, `no` refuses.
- **Changed or revoked host key:** refused. No answer and no `StrictHostKeyChecking` value accepts it. As with `ssh`, what is
  trusted is whatever the known hosts files in use say.
- **Passphrase:** asked once the server has accepted the key; an empty one passes the key over.
- **PIN** of a PKCS #11 token: asked once; an empty or wrong one passes the token over ([client.md](client.md#pkcs-11-tokens)).
- **Password and keyboard-interactive:** up to `NumberOfPasswordPrompts` times each, keyboard-interactive first unless
  `PreferredAuthentications` says otherwise. Text from the server has its control characters replaced.

The terminal is restored when the tool ends, by signals too (not by `SIGKILL`).

## `onessh scp [options] source ... target`

The classic protocol, as `scp -O`; the server needs an `scp` program. One side is remote: `[user@]host:path` or
`scp://[user@]host[:port]/path`. Options: `-r`, `-p` (times and modes), `-P port`, `-i`, `-F`, `-o`, `-J`, `-B` (ask nothing),
`-v`, and `-q` and `-O`, which change nothing here. Exit status 0, 1 when something was not copied, 255 when there was no
connection.

## `onessh keyscan [-p port] [-t types] [-T seconds] host ...`

Prints the host keys as `known_hosts` lines, without logging in. `-t` takes `rsa`, `ecdsa` and `ed25519` (all three by default);
`-T` is the time allowed for each key, 5 seconds by default. Nothing about the keys is verified. Exit status 0 when at least one
key was printed, else 1.

## Differences from OpenSSH

- Options of `ssh`, `scp` and `ssh-keyscan` that are not listed are errors: for example `-f`, `-W`, `-4`, `-6`,
  `-C` (use `-oCompression=yes`), `-q` for `ssh`, `scp -3`, `keyscan -H` and `-f`.
- Configuration that the library cannot honour stops the connection ([ssh-config.md](ssh-config.md)). `ForwardX11` works together with `ForwardX11Trusted` only ([forwarding.md](forwarding.md)).
- No `~` escape sequences.
- With forwardings and a command, the forwardings end when the command does.
- A signal ends the tool with the usual status of a process killed by it (143 for `SIGTERM`), not 255.
- `scp` takes remote paths literally (no remote wildcards), does not copy between two servers, and shows no progress.
- Encrypted keys in the older PEM formats are not asked about; add them to an ssh-agent or convert them.

## `onessh keygen`

The certificate and revocation list modes of `ssh-keygen`, with its letters ([certificates.md](certificates.md)). It makes no
keys.

```
onessh keygen -s ca_key -I id -n principals [-h] [-V validity] [-z serial] [-O option] key.pub ...
onessh keygen -L -f certificate
onessh keygen -k -f krl [-u] [-s ca.pub] [-z version] [file ...]
onessh keygen -Q [-l] -f krl [file ...]
```

**Signing** (`-s`) writes `key-cert.pub` beside each `key.pub`. An encrypted authority key is asked for like any passphrase
([Questions](#questions)). A certificate that is there is replaced; anything else there is left alone and is an error. As with `ssh-keygen`, an authority
key that others can read or change is refused (Linux and macOS).

| Option | Meaning |
|---|---|
| `-I id` | The key ID, which servers log |
| `-n names` | Principals, comma separated: user names, or host names with `-h`. Required |
| `-h` | A host certificate |
| `-z serial` | Serial number, 0 if not given |
| `-V [from:]to` | Validity: `always`, `forever`, `-1h` (from), `+52w` or `+1h30m` (to), `YYYYMMDD[HHMM[SS]]` (local, or UTC with `Z`), `0x` seconds. A single value is the end. Without `-V`, for ever; with an end only, from a minute ago |
| `-O option` | `clear`, `permit-*` and `no-*` for `X11-forwarding`, `agent-forwarding`, `port-forwarding`, `pty` and `user-rc`, `force-command=`, `source-address=`, `verify-required`, `no-touch-required`, `critical:name[=value]`, `extension:name[=value]`. A user certificate starts with the five permissions |

**Showing** (`-L`) prints each certificate of a file; the status is 255 if a signature does not verify.

**Revocation lists.** `-k` writes a new list, replacing one that is there; `-u` adds to it and raises its version. A file that
is neither a list nor empty is never written over. Each input line is a public key (revoked in full), a certificate (revoked by
serial number, or by key ID when it has none), or one of `serial: n[-m]`, `id: name` (both need `-s ca.pub`), `key:`, `sha1:` or
`sha256:` followed by a public key, `hash: SHA256:...`. Nothing is written if any line is wrong.

**Asking.** `-Q` prints `REVOKED` or `ok` for each key and certificate, with status 1 if any is revoked and 255 on an error.
`-l` shows the list. A signature on a list is not checked.

Files are written whole, beside the path and renamed over it. A link at that path is replaced by the file, with a warning,
and what it named is left alone; a new one is readable by all and writable by its owner, since
neither a certificate nor a list is secret. No private key is ever written or printed.

Unlike `ssh-keygen`: `-n` is required; `-z +n`, and signing with a key in an agent (`-U`) or a token (`-D`), are not offered
(use the library, [certificates.md](certificates.md#from-code)).

## `onessh serve`

```
onessh serve --authorized-keys file [grant ...] [--listen address[:port]] [--host-key file] [--revoked-keys file]
```

A server for the account that starts it. It never switches users: a login under any other name is refused. Only public keys and
certificates of the `authorized_keys` file get in, with its options applied ([server.md](server.md)). The file must exist. On
Linux and macOS it and every directory above it, up to the home directory (the root for a file outside it), must belong to you or
to root and be writable by nobody else, the group included; symbolic links are resolved first. This is checked at start and at
every login, and the error names the path to `chown` or `chmod`.

- **Revoked keys:** `--revoked-keys file` refuses what a KRL or a list of public keys revokes; while the file cannot be used, no
  key logs in ([server.md](server.md#revoked-keys)). Like the `authorized_keys` file it must exist and must not be writable by
  others, checked at start and at every login. Replace it by renaming a new file over it, as `onessh keygen` does.
- **Address:** `127.0.0.1:2222` unless `--listen` says otherwise (`[::1]:22`, `0.0.0.0:2200`; port 0 picks a free one).
- **Host key:** an Ed25519 key in `--host-key`, by default `onessh/ssh_host_ed25519_key` under `$XDG_CONFIG_HOME` or
  `~/.config` (`%LOCALAPPDATA%` on Windows). It is made on first use, readable by its owner only; one open to others is refused.
  Its fingerprint is printed at start.
  On Linux and macOS it is refused if others can read it, or if it or a directory above it fails the test made of
  `authorized_keys`; the error names the path and the fix.
- **Grants:** nothing is allowed unless named, and a server with nothing to grant does not start.

| Grant | Allows |
|---|---|
| `--shell` | The user's shell |
| `--exec` | Commands, `scp -O` among them |
| `--pty` | Pseudo-terminals |
| `--scp directory` | `scp -O` in both directions under that directory, by the built-in server ([server.md](server.md)): no `--exec`, shell or `scp` program. Linux and macOS |
| `--scp-read-only` | With `--scp`: downloads only |
| `--command text` | Runs this in place of what a client asks for; `--shell` or `--exec` still decides what may be asked |
| `--permit-open host:port` | Connections made from the server for the client (`-L`, `-D`, `-J`); `*` for any port |
| `--permit-listen [host:]port` | Listening on the server for the client (`-R`) |
| `--gateway-ports` | Those listeners on other addresses than loopback |
| `--accept-env pattern` | Variables a client may set |

With `--scp`, every `scp` command goes to the built-in server, also when `--exec` is granted. Everything under the directory is
served, hidden files included: a directory holding the host key or the `authorized_keys` file gives a client the key, or (when it
may write) the say over who logs in, and `serve` warns of that when neither `--shell` nor `--exec` already gives as much.

A rule whose host is `*` or a name does not by itself reach addresses that are not public; see [server.md](server.md). Audit
events go to standard error, one line each. `SIGINT`, `SIGTERM` or `SIGHUP` stops the server and hangs up its sessions; one it was started to ignore (`nohup` for `SIGHUP`)
stays ignored.
