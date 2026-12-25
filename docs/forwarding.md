# Forwarding and jump hosts (client)

## Streams through the server

`SshConnection.OpenTcpAsync` opens a `direct-tcpip` channel (RFC 4254 section 7.2): the server resolves the name and connects.
`OpenUnixSocketAsync` does the same for a Unix socket of the server (`direct-streamlocal@openssh.com`, `PROTOCOL` section 2.4).
Both return an `SshTunnelStream`.

- `CompleteWrites` sends end of file; reading goes on. A read returns 0 only after the other end sent end of file or closed.
- A lost SSH connection is not an end of data: reads and writes throw `SshDisconnectedException`.
- Disposing closes the connection and drops what was not read.
- A refusal raises `SshChannelOpenException` with the server's reason code and leaves the connection usable.
- A stream nobody reads fills its own window and stops its sender, not the other channels.

The number of channels of a connection is limited by `SshLimits.MaxChannels` (64).

## Port and socket forwards

| Call | ssh(1) | Listens | Connects |
|---|---|---|---|
| `ForwardLocalAsync` | `-L` | here: TCP or Unix socket | from the server: host and port, or Unix socket |
| `ForwardRemoteAsync` | `-R` | on the server: address and port, or Unix socket | here: TCP or Unix socket |
| `ForwardDynamicAsync` | `-D` | here: SOCKS proxy | from the server, where each client says |
| `ForwardRemoteDynamicAsync` | `-R [bind:]port` | on the server: SOCKS proxy | from here, where each client says |

- A local listener is where the caller says. Use a loopback address unless others are to use the forward: no credentials are asked
  for. A Unix socket is created with mode 0600, must not exist, and is removed when the forward stops
  (`SshClientSettings.StreamLocalBindMask` and `StreamLocalBindUnlink` change the first two).
- The server is asked to listen with `tcpip-forward` (RFC 4254 section 7.1) or `streamlocal-forward@openssh.com` (`PROTOCOL`
  section 2.4). With port 0 it chooses the port, reported by `BoundPort`. A refusal raises `SshRequestRefusedException`.
  Replies come in request order; a cancellation token ends the wait, and a forward granted after that is cancelled.
- **The server decides where its port listens, whatever address you ask for.** An OpenSSH server with `GatewayPorts yes` listens on
  all its addresses even when asked for `localhost` (sshd_config(5)), so the port, and what it leads to here, can be public. Its
  default, `no`, keeps every such port on loopback. Check the server's setting before you forward something private.
- The server may open a channel only for a forward that was asked for. A `forwarded-tcpip` channel is matched by port, and by
  address when two forwards share a port; a `forwarded-streamlocal` channel by path. Every other channel is refused.
- End of file passes through in each direction on its own. A connection cut for any other reason, a lost SSH connection included,
  is reset (TCP), so it is not taken for the end of the data. Unix sockets have no reset, and on macOS and iOS none is sent:
  a peer that is reading there can miss it and wait for ever, so a cut connection is shut down and looks like a normal end.
- A destination that is refused or unreachable ends that one connection; the forward goes on.
- Each forward serves at most `SshLimits.MaxChannels` connections at once, and all channels of the connection share that limit.
  Opening a channel and connecting here are each held to `SshClientSettings.ConnectTimeout`.
- `SshForward.Completion` completes when the forward is disposed or the connection is closed from this side, and faults when the
  connection is lost or the listener fails. A lost connection gives the exception `SshConnection.Completion` has, an
  `SshDisconnectedException` or another `SshException` such as `SshProtocolException`. Disposing cancels the server's listener and resets the connections; the forward from
  an `Ssh.Forward*Async` call also disconnects.

## Agent forwarding

Set `SshCommand.ForwardAgentSocket`, call `OpenShellWithAgentAsync`, or set `SshClientSettings.ForwardAgentSocket` for every
command and shell. It is off by default. **Anyone who controls the server, its root user included, can use every key in the
forwarded agent to sign while connected.** Forward only to servers you trust with that; a jump host does not need it.

- The client asks with `auth-agent-req@openssh.com` before the command or shell starts. A refusal leaves the session running
  without it (`SshSession.IsAgentForwarded`).
- `sshd` accepts the request once per connection and answers failure to later sessions, though they get the agent too
  (observed against 10.6p2); such a session counts as forwarded.
- The server may open `auth-agent@openssh.com` channels only while a session that asked is open. Each is relayed to the named Unix
  socket, or on Windows also to a named pipe (`\\.\pipe\openssh-ssh-agent`). One agent per connection, at most 16 channels at
  once.
- An agent that cannot be reached, or does not begin to answer within `SshLimits.AuthenticationTimeout`, fails that channel only.
  Relayed channels end with the connection.
- From the configuration, `ForwardAgent` sets this for the host it applies to (see [ssh-config.md](ssh-config.md)). A jump
  host runs no session, so it is never lent the agent. SCP copies are not either, as with scp(1).
- Each relayed connection is first bound to the server with `session-bind@openssh.com` (`PROTOCOL.agent`), as `ssh` does, so
  keys restricted to destinations with `ssh-add -h` stay restricted. An agent without the extension is used all the same.

### Logging in with an agent key

Before an agent is asked to sign for a login, the same request (not marked as forwarding) tells it the server's host key and
session, for each jump host and the target in turn. A key added with `ssh-add -h` therefore logs in to the hosts it allows and is
refused for others, and the next credential is tried. This covers agent keys from the one-line calls, `SshCredential.AgentKey`
and `AgentKeysAsync`; a key object of OneCrypto's agent client passed to `SshCredential.Key` signs without it. The binding goes
over a private socket (in a directory only this user can enter) that leads to the agent for the length of one signature. Such a
signature has 60 seconds from the one-line calls and two minutes from explicit credentials.

## X11 forwarding

Set `SshCommand.X11`, call `OpenShellWithX11Async`, or set `SshClientSettings.X11` for every command and shell. It is off by
default. `SshX11Forwarding.Trusted(display, authorityFile)` names the display;
`SshX11Forwarding.TrustedFromEnvironment()` takes `DISPLAY` and `XAUTHORITY` (or `~/.Xauthority`) and is null without a
display. Subsystems and file copies are never lent one.

**Forwarding is trusted, as with `ssh -Y`. A program on the server that reaches the display can do with it what any program
on your own machine can: read every keystroke, including passwords typed into other windows, take pictures of the screen,
read the clipboard, and type and click for you.** So can anyone who controls the server, its root user included. Forward only
to a server you would trust with your whole desktop session.

The restricted forwarding of `ssh -X` is not offered. It needs a cookie that the X server's SECURITY extension limits, which
`ssh` obtains by running `xauth` against the display; where the extension is off, `ssh -X` sets up no forwarding at all
(observed against 10.6p2). This library runs no `xauth`, and will not hand out full access under the name of restricted.

- The client asks with `x11-req` (RFC 4254 section 6.3.1) before the command or shell starts, with a random
  `MIT-MAGIC-COOKIE-1` cookie made for that session. A refusal leaves the session running without it
  (`SshSession.IsX11Forwarded`).
- An `x11` channel is refused unless a session of the connection has asked and is still open. On an accepted channel the X
  connection setup is read first. Unless it shows the cookie of a live session, compared in constant time, the channel is closed
  and the display is not even connected to. The display's own cookie then takes the place of the session's, so it never leaves
  this machine. With no cookie for the display in the authority file, none is sent.
- At most 32 X connections are served at once. A client has `ConnectTimeout` to send its setup. What one session was lent, open
  connections included, ends with its channel.
- `SshX11Forwarding.SingleConnection` admits one X connection (RFC 4254 section 6.3.1).
- The display is `:n` (the Unix socket `/tmp/.X11-unix/Xn`; TCP port 6000 + n on Windows), `host:n.screen` (TCP), or the path
  of a socket, as macOS sets it. An abstract socket is not tried.
- A browser cannot reach a display: `PlatformNotSupportedException`.

## SOCKS

SOCKS 4, 4a and 5 (RFC 1928), the CONNECT command only, without authentication, as `ssh -D`. Names are sent to the server to
resolve and must be printable ASCII. A client has `ConnectTimeout` to complete its request, and the proxy holds at most 520 bytes
of it. SOCKS 5 replies: 2 when the server's policy forbids the destination, 5 when it cannot connect, 1 otherwise.

`ForwardRemoteDynamicAsync` speaks the same SOCKS to clients at the far end of each channel. **Anyone who can connect to the
server's port reaches what this machine can reach**, so keep the port on the server's loopback or name the destinations.
`permittedDestinations` (`PermitRemoteOpen`) lists `host:port` pairs, `*` standing for any host or any port; names are compared
as the SOCKS client sends them, before any lookup. Names are resolved here. The request has `ConnectTimeout` and at most 520
bytes, the connect has `ConnectTimeout`, and a refused or failed destination gets a SOCKS failure reply.

To reach the SSH server itself through a SOCKS or HTTP proxy, see `SshProxy` in [client.md](client.md#proxies).

## Jump hosts

`SshClientSettings.JumpHosts` lists the hosts to go through, first one first, as `ssh -J` does (ssh(1)). Each has its own
user, credentials, host key verifier, algorithms, limits and time-outs; nothing is inherited from the target. The client logs
in to the first, opens a `direct-tcpip` channel to the second, logs in to it over that channel, and so on to the target. The
chain may be of any length.

- The first jump host may have jump hosts of its own, which go before it. Those of later hosts are not used: each is reached
  through the one before.
- Only the first jump host may set `OpenTransport`.
- A jump host that cannot be connected or logged in to, cannot open the connection onward, or is lost, raises
  `SshJumpHostException` with its number and name; the cause, with its own type, is the inner exception. Failures of the target's
  own host key, algorithms or authentication are raised as they would be without jump hosts.
- After connecting, a lost jump host ends the connection with `SshDisconnectedException`; its inner exceptions name the hop.
- Closing the connection, or losing it, closes every hop, last first.
