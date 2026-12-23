# The connection protocol in the engine

Channels, flow control and requests: RFC 4254, RFC 4335 (`break`) and OpenSSH's `PROTOCOL` §2. This page says what the engine does
where those documents leave a choice.

## Channels

- Local channel numbers count up and are not reused until the counter wraps.
- At most `MaxChannels` channels exist at once. An open beyond that is refused with `RESOURCE_SHORTAGE`; `OpenChannel` throws
  `SshChannelOpenException`.
- A peer's `CHANNEL_CLOSE` is answered at once and `ChannelClosed` is raised; requests still unanswered in either direction get no
  reply. After our own close, what the peer had in flight is counted and dropped, and `ChannelClosed` follows its close.
- A command on a closed channel does nothing, except `SendData`, which throws `InvalidOperationException`: its zero means "try
  again".
- A client accepts only `forwarded-tcpip` and `forwarded-streamlocal` channels it asked for, matching TCP forwards by port number
  (RFC 4254 §7.2) and Unix forwards by path, and `x11` and `auth-agent@openssh.com` channels only while a session channel that
  asked for that forwarding is open. A single-connection X11 request admits one channel.

## Flow control and memory

- A channel starts with `MaxBufferedBytes / MaxChannels` of window (256 KiB by default, at most `ChannelWindowSize`) and doubles at
  each window adjust up to `ChannelWindowSize`.
- Windows granted plus bytes not yet consumed stay within `MaxBufferedBytes`, except that no channel gets less than one maximum
  packet. The bound per connection is therefore `MaxBufferedBytes` plus twice `MaxChannels` packets.
- Unread data costs memory in proportion to its bytes, whatever the size of the packets it came in: the engine keeps only the count
  once an event has been read, and the streams pack the bytes.
- Bytes of a channel the peer closed stay counted until the application consumes them or closes the channel. Once `MaxChannels`
  channels the peer opened and closed still hold unread bytes, its next open is refused.
- Standard output and standard error share the window; the application chooses when each byte is credited. Extended data of any
  other type is discarded and credited.
- `SendData` takes no more than the peer's window, and no more than keeps unwritten output within `MaxBufferedBytes`.

## Outcomes of a misbehaving peer

| The peer | Outcome |
|---|---|
| sends data beyond the window or beyond the maximum packet size | disconnect, protocol error |
| sends data or a second end of file after end of file | disconnect |
| sends empty data | ignored |
| raises a window past 2^32-1 | disconnect |
| offers a maximum packet size of zero | disconnect |
| names a channel that is not open | disconnect |
| sends a reply nothing asked for | disconnect, except as below |
| sends a failure for a global request that asked for no reply | ignored, once for each such request we sent: Dropbear 2019.78 does so with `hostkeys-00@openssh.com` |
| leaves more than `MaxPendingRequests` requests unanswered (per channel, and for global requests) | disconnect |
| keeps provoking replies without reading them | disconnect |
| sends an unknown request or channel type | refused |

## Server policy

A server engine checks every open and request against the principal's `SshSessionPolicy` and reports only what it allows. Each
refusal raises `PolicyRefused` for the audit trail.

| Asked | Needs |
|---|---|
| `session` channel | `AllowShell`, `AllowExec` or a subsystem, and fewer than `MaxSessions` session channels |
| `shell`, `exec` | `AllowShell`, `AllowExec` |
| `subsystem` | its exact name in `Subsystems` |
| `pty-req` | `AllowPty`, well-formed modes, once, before the program starts |
| `env` | a name matching `AcceptEnvironment`, before the program starts; at most 128 variables and 64 KiB per channel |
| `x11-req` | `AllowX11Forwarding`, a hexadecimal cookie, once, before the program starts |
| `auth-agent-req@openssh.com` | `AllowAgentForwarding` |
| `window-change` | a granted pseudo-terminal |
| `signal`, `break` | a requested program |
| `direct-tcpip` | a `LocalForwarding` rule |
| `tcpip-forward` | a `RemoteForwarding` rule; port 0 needs a rule without a port, or with port 0 |
| `direct-streamlocal@openssh.com` | a `LocalStreamForwarding` pattern |
| `streamlocal-forward@openssh.com` | a `RemoteStreamForwarding` pattern |
| cancelling a forward | that forward in place |

- At most one of shell, exec or subsystem runs on a session channel.
- A refused `shell` or `exec` on a session that runs nothing closes the channel: the failure reply first, when one was asked
  for, then `CHANNEL_CLOSE`. This holds whether the policy or the application refused, and what the client sends for that
  channel in between is dropped. RFC 4254 leaves this open, and some clients otherwise wait for ever. A refused `subsystem`,
  `pty-req` or `env` leaves the channel open, so that the client can ask for something else; a forced command is judged by what
  the client asked for.
- A forced command replaces whatever is run, after the request passed its own grant; it grants nothing by itself.
- Host patterns use `*` and `?`, ignore the case of ASCII letters and are compared with the name as the client sent it, without
  resolving it. Names with control characters or spaces match nothing; a pattern with wildcards takes ASCII names only.
- Addresses and names are matched apart. Anything the resolver reads as an address (short, octal or hexadecimal IPv4, brackets, a
  zone, IPv4-mapped IPv6) is matched by value against address rules and `*` alone. An address rule is an address, a pattern of
  digits, dots and wildcards, or a pattern with a colon. A string with `:`, `%` or brackets that is no address, or an address with
  a trailing dot, is granted by `*` alone.
- In socket path patterns `*` and `?` stay within one segment; the pattern `*` alone grants every path. A path with a `.`, `..` or empty
  segment (`a//b`, a trailing slash) matches nothing. Symbolic links are the business of whoever opens the socket.
- At most `MaxChannels` forwards are listened on per connection.
- After `no-more-sessions@openssh.com`, opening a session channel ends the connection (`PROTOCOL` §2.2).
