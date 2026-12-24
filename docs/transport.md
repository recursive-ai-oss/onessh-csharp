# The transport

What the engine does with RFC 4253 and its extensions, where the specifications leave a choice.

## Identification

The engine sends `SSH-2.0-<SoftwareVersion>` first. A client accepts up to `MaxPreambleLines` other lines before the server's
string, each at most 8192 bytes, and takes `SSH-1.99-` as version 2; a server takes nothing but `SSH-2.0-` as the first line. The
string itself is at most 255 bytes.

## Algorithm offers and the Terrapin attack

Strict key exchange is offered under both its names. When a peer lacks it, ChaCha20-Poly1305 and CBC with encrypt-then-MAC may
not be used, and what we offer has to say so before negotiation. So when an offer holds one of those modes, `KEXINIT` waits for
the peer's. The wait ends after two seconds, and it is skipped when the peer's identification says it runs this library. When the
wait ends without the peer's `KEXINIT`, ChaCha20-Poly1305 is listed last, so that a client's own preference arrives at another
cipher. A server cannot steer that choice: a client without strict key exchange that prefers ChaCha20-Poly1305 and is that slow
is refused. If a
vulnerable mode is still selected, the connection fails with `SshNegotiationException`; `AllowTerrapinVulnerableModes` turns the
protection off.

Observed against OpenSSH 10.6p2 and 10.2p1 and PuTTY 0.83: a client sends `KEXINIT` on its own as soon as it has the server's
identification string.

## Keys

- A rekey starts after `RekeyAfterBytes` in either direction (1 GiB when unset), after 2^31 packets (RFC 4344 §3.1), after
  `RekeyInterval`, when the peer asks or when the application asks. While it runs, messages of the layers above are held and sent
  under the new keys.
- A server disconnects a peer that starts more than four rekeys before authenticating.
- A key exchange costs much more work than the bytes that ask for it, so those the peer starts are limited, in both roles. One
  is free when enough traffic has passed since the last. For finite-field Diffie-Hellman (group exchange included) that is
  512 KiB, counting what was received and a sixteenth of the channel data sent. For any other method it is 4 KiB, counting what
  was received and half of the channel data sent. An exchange that is not free is paid for from a budget of 16 finite-field or
  512 other exchanges, which refills at one finite-field or 32 other exchanges every 10 seconds. When the budget is spent the
  connection ends with reason `KEY_EXCHANGE_FAILED`.
- What that means for a busy peer's `RekeyLimit`, as tried with OpenSSH 10.6 in both roles:

  | the peer's `RekeyLimit` | while the peer sends to us | while we send to it |
  |---|---|---|
  | curve25519 or hybrid, 8K or more | goes on | goes on |
  | curve25519 or hybrid, 4K | goes on | cut after some 500 exchanges |
  | `diffie-hellman-group18-sha512`, 8M and 16M | goes on | goes on |
  | `diffie-hellman-group18-sha512`, 1M | goes on | cut after some 16 exchanges |
  | `diffie-hellman-group18-sha512`, 512K | cut after some 16 exchanges | cut after some 16 exchanges |

- On one connection, a peer that only asks for new keys, with or without padding in between, gets a few seconds of processor
  time at most for each megabyte it sends. The budget belongs to the connection: a peer that connects again has a new one, so
  this does not bound what many connections cost together. While we are sending data the bound is by that data instead: one exchange for each 8 KiB of it (8 MiB for
  finite-field groups), as a peer with a small `RekeyLimit` would get. With curve25519 that is up to about 0.6 s of processor
  time for each MiB sent.
- A rekey that does not finish within `KeyExchangeTimeout` closes the connection.
- Closing the connection zeroes the keys, the shared secret and the ephemeral private keys.
- A client verifies the server's signature before asking about the host key, and sends nothing until the key is accepted. A
  server whose host key changes at a rekey is disconnected. RSA host keys under 1024 bits are refused.
- Compression state starts afresh with each set of keys (RFC 4253 §6.2).
- With `zlib@openssh.com` a client starts compressing when `SSH_MSG_USERAUTH_SUCCESS` reaches it, so a server takes packets as
  they are until one begins a zlib stream (RFC 1950); no message a client may send reads as that header.
- Group exchange asks for 2048 to 8192 bits, preferring 3072, or 4096 when a derived key is longer than 256 bits. A server picks
  the smallest RFC 3526 group of at least the preferred size within the client's bounds. Private exponents are 1024 bits.

## Bounds

- A packet length is checked against `MaxPacketLength` (never below 35000) before the packet is buffered. A decompressed payload
  is held to the same limit.
- While a decision is pending, input pushed anyway is bounded by `MaxBufferedBytes` plus one packet.
- A connection whose unsent output passes twice `MaxBufferedBytes` is closed; before authentication the bound is 256 KiB.
- Whatever the limits say, queued output is at most 1 GiB, of which channel data takes at most 512 MiB, and a packet length
  accepted is below 1 GiB.
- A name list holds at most 256 names.
- With CBC and a MAC over the plaintext, a bad length or MAC is reported only after `MaxPacketLength` plus the MAC has been read
  from the start of the packet, with the same error. Processing time is not equalised.
- Extensions are accepted right after the peer's first `NEWKEYS`, and by a client until authentication succeeds.

## Keepalive and ping

After authentication, a silent peer is asked for a reply every `KeepAliveInterval`: by a request of the connection protocol, or
by `ping@openssh.com` when the peer has it. A peer that offers neither gets `SSH_MSG_IGNORE`, which keeps the path open but
cannot show that the peer is gone. A ping is answered only after authentication, outside a key exchange and while the peer is
reading (`PROTOCOL` §1.8).

## Closing the socket

Closing a TCP socket with unread bytes in it sends a reset, which drops what was still on its way out, the disconnect message
included. So a socket that the client opened, or that `SshServerListener` accepted, is closed in two steps: the sending side is
ended, then what still arrives is read and dropped until the peer closes, for at most 1 second and 4 MiB. Disposing a connection
whose server does not close takes that second longer. The listener does this after the connection has given up its place among
the unauthenticated and whatever `AdmitConnection` returned, for at most 64 sockets at a time; further ones are closed at
once. A transport stream the application supplies is closed as it is.
