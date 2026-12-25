# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.1] - 2026-12-25

Limits on what hostile input can cost. Update if you run a server that uses `SshPasswordList` or `SshAuthenticators.RevokedKeys`.

### Fixed

- **Memory before login.** Wrong passwords could make a server that uses `SshPasswordList` take 1.7 GB: about 160 KB of them over 9
  connections were enough, from anyone who could connect. Servers that do not use it were not exposed. The fix is in OneCrypto
  1.2.0, which this version requires; the same attack now peaks at about 380 MB.
- **Revocation lists.** A server using `SshAuthenticators.RevokedKeys` read the whole list again for each public key query, before
  login: 1 MB of queries took about 6 CPU seconds with a 1 MB list and over 100 with a 32 MB one. A list is now read again when it
  has another length or other times, or is another file (told on a current Linux), and otherwise at most once a second, so a
  change that keeps all of these counts within a second. `RevokedHostKeys` on the client does the same. An `authorized_keys`
  file is still read at every look, and compared instead of hashed.
- **Key exchanges.** A peer could keep a processor busy by asking for new keys over and over: with finite-field Diffie-Hellman each
  exchange cost about 0.2 s for some 500 bytes received. Exposed were clients connected to a hostile server they trusted (the
  server picks the method), and servers with finite-field groups turned on, to users who had logged in. Exchanges the peer starts
  with little traffic in between are now limited, and the connection ends when the limit is passed. With OpenSSH 10.6 a busy
  connection goes on at a `RekeyLimit` of 8K or more over curve25519 and hybrid exchanges. At 4K it is cut while we are the
  sender. Over `diffie-hellman-group18-sha512`, 8M or more goes on; 1M goes on while the peer sends and is cut while we send;
  512K is cut. See [transport](docs/transport.md).
- **Key files from others.** An encrypted PKCS #8 key file whose scrypt setting has N×r×p over 2^23 is refused: it could take 20
  seconds and 1 GiB to open. A file that asks for too much, whether by scrypt, PBKDF2 or bcrypt rounds, now raises
  `NotSupportedException` saying why, not a passphrase error.
- A PuTTY (`.ppk`) or ssh.com private key file is now recognised: a `NotSupportedException` names the `puttygen` command that
  converts it, where the error used to say only that there is no private key block.
- An encrypted PKCS #8 key opened without a passphrase reports `PasswordRequired`, as the other encrypted forms do, not
  `WrongPasswordOrCorrupt`. A file encrypted with an empty passphrase still opens without one.
- A time limit longer than a .NET timer takes, about 49 days, is no longer an error: `ConnectTimeout`,
  `ForwardConnectTimeout`, `AuthenticationTimeout` with agent forwarding, the drain time of `SshServer.RunAsync` and, on
  Windows, `HangupGracePeriod`. A longer one counts as 24 days.
- Documentation: the one-line calls do attempt host-based, password and keyboard-interactive logins, and no published package
  adds SFTP. The packages no longer carry the tag `sftp`. Also new there: failed logins are counted per connection and no account
  is ever locked, and an OpenSSH server with `GatewayPorts yes` listens on all its addresses even when asked for `localhost`.
  Corrected: the time limit on an agent's login signature, what a proxy sees and which limits apply to it, callbacks that block,
  and the exceptions a lost connection gives.

## [1.0.0] - 2026-12-24

The first release: an SSH client and server for .NET 10, on Linux, macOS and Windows.

### Client

- **One-line calls:** run a command, read its output line by line, open a shell, copy files and forward ports with `Ssh.*`. They
  use your `ssh_config`, keys, agent, jump hosts and `known_hosts` as `ssh` does. A setting they cannot follow is an error that
  names the line.
- **Connections of your own:** `SshConnection` over TCP or any stream, with sessions, terminals, signals, subsystems and tunnels.
- **Host keys:** an unknown key is an error that names the fix, and a changed or revoked key is always refused. `known_hosts`,
  pins, certificate authorities, revocation lists and host key rotation are supported.
- **Logging in:** keys from OpenSSH and PEM files, ssh-agent, PKCS #11 tokens, certificates, passwords, keyboard-interactive,
  host-based and Kerberos, and chains of several methods.
- **Forwarding:** local, remote and SOCKS, with TCP and Unix sockets; agent and X11 forwarding.
- **Proxies:** jump hosts, `ProxyCommand`, SOCKS and HTTP proxies.
- **Copying files:** the classic `scp` protocol, with checks on everything the server sends.
- **In the browser:** the client runs on WebAssembly over a WebSocket.

### Server

- **Your own users:** `SshServer` with authenticators for `authorized_keys` (with all its options), passwords, certificate
  authorities, Kerberos and revocation lists, or one you write.
- **Deny by default:** a policy for each user says which commands, shells, terminals, subsystems, copies and forwards are
  allowed. Everything else is refused.
- **Sessions:** answer commands in your code, or run real processes and shells on a terminal.
- **Limits before login** on time, attempts and connections, in total and for each source address, and audit events for what
  happens.
- **Hosting:** `RecursiveAI.OneSsh.Hosting` for the .NET generic host and `RecursiveAI.OneSsh.AspNetCore` for Kestrel.

### Algorithms

- Key exchange starts with the post-quantum hybrids `mlkem768x25519-sha256` and `sntrup761x25519-sha512`. The defaults follow
  current OpenSSH.
- Old algorithms are off until you name them. When a device offers nothing else, the error gives the setting to add.
- A FIPS set of algorithms.

### The `onessh` tool

- `onessh` works like `ssh`, with `onessh scp`, `onessh keyscan`, and `onessh keygen` for certificates and revocation lists.
- `onessh serve` is a server for your own account.

### Known limits

- No SFTP; file copies use `scp`.
- The code has not been independently audited yet.
- Old algorithms stay off by default for a reason. With CBC ciphers the time taken to refuse a bad packet is not equalised.
- The client does not read the key files of FIDO security keys. The server accepts logins with such keys.
- On Windows the client cannot reach the OpenSSH agent, which listens on a named pipe. A server on Windows does not offer scp, X11
  or agent forwarding, or Unix sockets.
