# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Client: `ssh_config`'s `CanonicalizeHostname` and its companions, `KnownHostsCommand`, `CheckHostIP`, `ChannelTimeout`,
  `BindInterface`, `LocalCommand`, `SessionType`, `StdinNull` and `ForkAfterAuthentication` are followed; they were refused or
  ignored before. A library cannot go to the background, so `ForkAfterAuthentication` only stops input being read.
- Client: `RunAsync`, `RunLinesAsync` and `ShellAsync` follow the configuration's `RemoteCommand` and `RequestTTY` as
  `ssh host` does. `ExecuteAsync` does not run a `RemoteCommand`.
- Client: a SOCKS proxy on the server that connects from here (`ForwardRemoteDynamicAsync`, `RemoteForward port`,
  `onessh -R port`), limited by `PermitRemoteOpen`.
- Client: keystroke timing is obscured in sessions with a terminal, on by default (`SshClientSettings.KeystrokeInterval`,
  `ObscureKeystrokeTiming`).
- Client: `StreamLocalBindMask`, `StreamLocalBindUnlink` and `RevokedHostKeys` (lists of keys and key
  revocation lists) are followed.
- Server: `SshAuthenticators.RevokedKeys` and `onessh serve --revoked-keys` refuse the keys and certificates that a key
  revocation list or a list of keys revokes.
- Client: `known_hosts` is written through a symbolic link only when the link belongs to the user or root.
- `onessh keygen` writes a file of its own where a link stood, and never through it.
- `onessh keygen -s` refuses an authority key that others can read or change.
- Server: what a login attempt holds in memory for `authorized_keys` and revocation lists no longer grows with their size.
- `onessh serve --revoked-keys` wants a file that exists and that only its user or root can change.
- `onessh keygen` signs and shows user and host certificates, and makes, updates, shows and asks key revocation lists.
- Errors for an RSA key refused by a server that knows only SHA-1, and for a browser with nothing to offer, say why.
- PEM private keys (PKCS #1, PKCS #8, SEC 1, encrypted too) wherever a key file is read.
- `SshKeyFile`, `SshCredential.PrivateKeyFile` by path, `SshHostKey.FromFile` and `LoadOrCreate`. `ReadPrivateKey` is now
  `SshKeyFile.Read`, and the byte-taking `PrivateKeyFile` is `SshCredential.PrivateKey`.
- SOCKS5, SOCKS4a and HTTP `CONNECT` proxy transports (`SshProxy`).
- What was negotiated: `SshConnection.TransportInfo`, `SshSessionContext.Transport` and `SshKeyExchangeAudit`.
- `SshClientSettings.For`, `SshAlgorithmPreferences.Add`, `PtyRequest` defaults, `SshServer.RunAsync`, `WithSubsystem`.
- A fingerprint pin of any of a server's host key types is accepted.
- Cancelling a command signals `TERM` before closing its channel.
- Sample programs (`samples/`) and a page for moving from SSH.NET (`docs/migrating-from-ssh-net.md`).
- Client: `SshWebSocket` carries SSH over a WebSocket, so that the client runs in a browser (`docs/browser.md`).
- Client: `PKCS11Provider` and `SshCredential.Pkcs11KeysAsync` log in with keys on PKCS #11 tokens.
- Client: `HostbasedAuthentication` in `ssh_config` is followed where the process can read a host key.
- Client: the one-line calls and `onessh` ask the `SSH_ASKPASS` program for passphrases, PINs and passwords.
- Client: `SshConnection.FailedForwardings` lists the configuration's forwardings that could not be set up.
- `onessh`: `-Y`, `-x`, `-X` and `-I`.
- Client: `ssh_config`'s `UpdateHostKeys` and `ForwardAgent` are followed; they were refused before.
- `3des-cbc`, for old peers; off unless named.
- Negotiation errors say how to opt in: the preference property, the `ssh_config` line and the `onessh -o` option.
- Client: an ssh-agent is told which server it signs a login for (`session-bind@openssh.com`), so `ssh-add -h` restrictions hold.
- Kerberos login (`gssapi-with-mic`): `SshGssapiCredential` and `GSSAPIAuthentication` on the client, and
  `SshAuthenticators.Kerberos` on the server.
- `onessh`: `-A` and `-a`, the server's login banner, `RemoteCommand` and `RequestTTY` from the configuration, and
  `serve --scp` for copying files under one directory. Client: `SshClientSettings.OnBanner` and
  `SshConfiguredRequest.AppliesSessionSettings`.
- `RecursiveAI.OneSsh.Hosting`: `AddSshServer` runs servers under the .NET generic host, drains them when it stops and writes
  their audit events to `ILogger`.
- `RecursiveAI.OneSsh.AspNetCore`: `SshConnectionHandler` serves SSH on a Kestrel endpoint.
- `SshServer.ServeAsync` overload with the local address and a token that drains the connection.
- Client: host key rotation (`UpdateHostKeys`): proven new host keys are recorded by `AcceptNew` and `KnownHostsUpdating`.
- Client: agent forwarding, off by default, per command or shell.
- X11 forwarding: the client lends its display (trusted, as `ssh -Y`), and the server gives a session a display as the policy
  allows. `ForwardX11` with `ForwardX11Trusted` in `ssh_config` turns it on.
- Server host key announcements and proofs, with `UpcomingHostKeys` for rotation.
- Server agent forwarding: `ssh -A` sessions get a private `SSH_AUTH_SOCK` relayed to the client, as the policy grants it.
- Server SCP: `SshSessionPolicy.Scp` serves `scp -O` uploads and downloads under a root directory, without a shell or `scp` program.
- The `onessh` tool: an SSH client used like `ssh` (commands, shells, forwardings, jump hosts), `onessh scp` and
  `onessh keyscan`; and `onessh serve`, a server for the account that starts it, deny by default.
- Client: `SshConfiguredClient` resolves a destination as `ssh` does, with a configuration file, `-o` options and callbacks to
  ask the user; `SshConnection.RunOnConsoleAsync` and `Completion`, `SshConsole.OpenTerminal`, `SshConfigRequest.Options`
  and `ScpOptions.TargetIsDirectory`.
- Client: local, remote and dynamic (SOCKS 4, 4a, 5) port forwards, with Unix sockets on either side.
- Client: file and directory copies with the classic scp protocol (`Ssh.UploadAsync`/`DownloadAsync` and the same on
  `SshConnection`, including streams), with progress, limits and checks on everything a server sends.
- Client: interactive shells (`Ssh.ShellAsync`, `SshConnection.ShellAsync` and `OpenShellAsync`), commands on a pseudo-terminal
  (`SshCommand.Terminal`) and `SshSession.BreakAsync`.
- Client: TCP and Unix socket streams through the server (`OpenTcpAsync`, `OpenUnixSocketAsync`) and connections through any number of
  jump hosts (`SshClientSettings.JumpHosts`).
- Server: one connection id on `AdmitConnection` (which now takes `SshConnectionInfo`), authentication attempts, session contexts
  and audit events; a listener on `IPv6Any` serves IPv4 clients under their plain addresses; `ServeAsync` returns only when the
  connection's handlers have ended.
- Server forwarding: local, dynamic and remote TCP and Unix socket forwarding as the policy grants it, with rules for what a
  granted name may resolve to, `AllowGatewayPorts`, listener limits and audit events.
- Server processes: `SshServerSettings.WithProcesses` serves shells and commands as real processes with terminals, resizing,
  signals, `exit-signal` and `SSH_CONNECTION`, and ends what a session started when it closes.
- Terminal backends: `SshProcessBackend` runs shells and commands on a pseudo-terminal or pipes (Linux, macOS, Windows ConPTY), with
  terminal modes, resize, signals and process-tree cleanup; `SshConsole` puts the client's terminal into raw mode and restores it.
- Server: `SshServer.ListenAsync` and `ServeAsync` with the authenticate, authorize and serve stages; `authorized_keys`, password
  list and certificate authority authenticators; `authorized_keys` options as policy narrowing; an application object on the principal that is disposed with the connection;
  an `AdmitConnection` callback; connection limits with
  `MaxStartups`-style random early drop and per-principal session caps; structured audit events.
- Connection protocol in the engine: channels, flow control within the connection limits, channel and global requests, and the
  server's deny-by-default policy checks, with a `PolicyRefused` event for each refusal.
- Strict host key trust: `known_hosts` reading and safe writing, host certificates, revocation, pins, `AcceptNew`, combined verifiers, host key algorithm ordering and the decision logic for host key rotation.
- User authentication (RFC 4252, RFC 4256) in the protocol engine for both roles: none, password with change requests, public
  keys and certificates (with `server-sig-algs` and host-bound authentication), keyboard-interactive, host-based, banners and
  multi-factor chains.
- `SshCredential.ReadPrivateKey` for OpenSSH private key files, and `SshPublicKeyCredential.SignAsync`.
- Client: `SshConnection` over TCP or any duplex stream, with `RunAsync`, `RunLinesAsync`, `ExecuteAsync` and subsystems; sessions with
  backpressured standard input, output and error. `RunLinesAsync` throws `SshExitException` after the last line of a failed command.
- `Ssh.ConnectAsync`, `Ssh.RunAsync` and `Ssh.RunLinesAsync` with `[user@]host` and `ssh://` destinations, the default identity files
  and `known_hosts`.
- The one-line `Ssh.*` calls follow `ssh_config`: host aliases, users, ports, identity and `known_hosts` files, algorithms,
  timeouts, keepalives and `SendEnv`/`SetEnv`; a setting they cannot honour is an `SshConfigurationException` naming the line.
- ssh-agent: the one-line calls offer the keys of `IdentityAgent` or `SSH_AUTH_SOCK` as ssh does;
  `SshCredential.AgentKeysAsync` and `SshCredential.AgentKey` do it with explicit settings. Not yet over the Windows named pipe.
- User certificates: the one-line calls use `CertificateFile`, `<identity>-cert.pub` and the certificates the ssh-agent holds,
  in ssh's order.
- `LocalForward`, `RemoteForward` and `DynamicForward` of `ssh_config` in the one-line calls.
- `ProxyJump` in the one-line calls, each hop with its own configuration.
- `ProxyCommand` in the one-line calls, and `SshProxyCommand.Transport` for explicit settings.
- `SshCredential.PrivateKeyFile`: an encrypted key file whose passphrase is asked for only when the server accepts the key.
- `SshClientSettings.MinimumRsaKeyBits` and `RequiredRSASize`: smaller RSA host keys are refused and smaller user keys are not
  offered.
- `SshClientSettings.Environment`: variables requested for every session. It and `SshCommand.Environment` are
  `IReadOnlyDictionary<string, string>`, copied when set.
- `ssh_config`: `SshConfig.ResolveAsync` reads OpenSSH client configuration for a destination (`Host`, `Match`, `Include`, tokens,
  algorithm lists, permissions) and reports each value with its source.
- The transport protocol for both roles: identification, binary packets, key exchange and rekey, strict key exchange, extension
  negotiation, `zlib` and `zlib@openssh.com`, keepalive, ping and disconnect.
- Key exchange: `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `curve25519-sha256`, the NIST-curve ECDH methods, `sntrup761x25519-sha512`, the MODP groups and group exchange.
- Packet protection: AES-GCM, AES-CBC, HMAC, ChaCha20-Poly1305, AES-CTR and UMAC.
- The `OneCryptoFeed` build property for building against a OneCrypto package from a local folder.
- `ssh-dss` host keys and logins with key files, off unless named.
- `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` signatures of security keys are verified.

### Changed

- Channel writes wait while 256 KiB of sealed packets are still to be written, so that sealing and sending overlap:
  large uploads are faster and hold less memory.
- Built on OneCrypto 1.1.0, so `chacha20-poly1305@openssh.com`, AES-CTR, UMAC, `sntrup761x25519-sha512` and finite-field
  Diffie-Hellman are offered as the algorithm sets say, and a browser can connect.
- Less memory is allocated for each connection, each command and each block of data moved.
- Server: after refusing a shell or command, the session channel is closed, so that clients which ignore the refusal end
  instead of waiting for ever. The client still reports the refusal as before.
- An algorithm negotiation error names everything that is missing at once, and adds to settings you changed instead of telling
  you to start from the default. A server's audit trail says what would accept an old client.
- The `Fips` set no longer has finite-field Diffie-Hellman, and `3des-cbc` is not offered yet.

### Fixed

- Data queued during a key exchange could grow past the output bound when sent, many times over with a peer that accepts only
  tiny channel packets, and the connection was then dropped.
- The reason given in a disconnect message is no longer lost to a TCP reset when its sender still had bytes to read: before it
  closes, the client and `SshServerListener` end their sending side and read for at most a second until the peer closes.
- Client: an unknown token in `ssh_config`'s `ProxyJump` could throw `FormatException` instead of `SshConfigurationException`.
- Server: a forwarded connection that reads slowly is no longer cut 10 seconds after the client closed its channel, losing the
  rest (it is cut when it takes nothing for 10 minutes); and a write that met the client's close before the close had been read no longer cuts the connection.
- `onessh serve` refuses a host key file that others can read or change.
- macOS and iOS: a cut forwarded connection is shut down instead of reset, so that its peer cannot be left waiting; it looks
  like a normal end there.
- A host, listen address or proxy name with a control character, and a socket path or `ssh_config` line with a NUL, is
  refused. An IPv6 address in brackets, as `Uri.Host` gives it, is accepted.
- `known_hosts` lines follow ssh for an address: they are matched as written against its usual form, with or without a final
  dot; a `@revoked` line holds in every spelling.
- A copy whose server reports an error and closes at once now always gives the server's error; it could give only "The
  server closed the transfer."
- A host written as an IP address in any spelling (`127.1`, `0x7f.1`) is matched against `known_hosts`, certificates and
  pins as that address, and a host that reads as an address with a made-up `%` scope is refused.
- The errors for a revoked host key and a refused host certificate, in the library and `onessh`, no longer suggest removing
  an entry. `SshHostKeyMismatchException.CertificateProblem` says why a certificate was refused.
- Private key files are read once, as bytes that are wiped, and an HTTP proxy login is no longer put into a string.
- Exception messages and `SSH_ASKPASS` questions no longer carry control or formatting characters a server sent.
- The streams of a disposed `SshConsole` throw `ObjectDisposedException`.
- Server: only LF ends a line of `authorized_keys`, and only space and tab separate its fields.
- Server: forwarding rules match an address, however it is spelled, only by address rules or `*`; name rules match names.
- Server: a Unix socket path with a `.` or empty segment is refused, as one with `..` is.
- Memory held for unread channel data is in proportion to its bytes, for any packet size.
- A peer can leave at most `MaxChannels` closed channels with unread data before its next open is refused.
- Server: forwarded connections, those still draining included, are bounded at twice the channel limit.
- Events waiting to be read hold a bounded amount of the peer's data; debug text and signal names are cut.
- Server: a client's terminal is at most 2048 columns by 2048 rows.
- Server on Windows: the server's own variable names are compared without regard to case.
- `onessh serve` refuses an `authorized_keys` file or folder that another user owns or can write to.
- Client: on iOS the one-line calls no longer read `/etc/ssh`, which in a simulator was the Mac's own.
- `KnownHostsCommand`'s `%H` refuses the names a command may not be given.
- Windows: host and user names that could turn into quotes in a command, or leave a directory in a file path, are refused;
  a quoted `Match exec` command runs as written; a server's text can no longer run a command through an `SSH_ASKPASS` batch
  file.
- SCP: error messages no longer carry text-reordering or invisible Unicode characters that a server sent.
- Client: `NumberOfPasswordPrompts` also limits how often the passphrase of an identity file is asked, as in `ssh`.
- Server: Dropbear 2019.78's `dbclient` is no longer disconnected after login for answering the host key announcement.
- Client: an RSA key logs in to OpenSSH 7.4, whose `server-sig-algs` names `ssh-rsa` and no `rsa-sha2` algorithm.
- With both known_hosts settings `none`, the default files were read.
- A file whose size Apple systems cannot report no longer raises `OverflowException`.
- Server: one address holding unauthenticated connections could keep every other client out for the grace time. Each
  source now has at most nine (`SshServerLimits.MaxStartupsPerSource`); raise it, or set 0, where many clients share an
  address behind a proxy or NAT.
- macOS: after a question was asked on the terminal (host key, password, passphrase), `onessh` and programs using
  `SshConsole.OpenTerminal` did not exit.
- A signal the process was started to ignore (`nohup`) no longer takes the console out of raw mode.
- Certificates signed by an `ssh-rsa` authority are accepted when the authority algorithms name `ssh-rsa`; they never verified.
- Host key rotation no longer signs or verifies with keys the host key algorithms do not allow (under `Fips`, Ed25519).
- Windows: while `known_hosts` was being rewritten, another connection could find no file and accept a changed host key as a new
  one (with `AcceptNew`), or fail because the file was in use. Readers now wait for the write, and a write waits for another
  program that has the file open.
- Windows: an invalid key exchange value from the other side is now reported as a key exchange failure, not as an unsupported
  curve.
- Server: narrowing a policy by another no longer yields a forwarding pattern that either one would refuse.
- Server: a forced command now runs only for a principal whose policy grants running commands.
