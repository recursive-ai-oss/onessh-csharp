# The protocol core: events and time

The protocol is a state machine without I/O, the class `SshEngine`. It opens no sockets, starts no tasks, threads or timers and
reads no clock. A runtime (or a test with a script and a fake clock) moves bytes and time; every protocol decision is the
engine's.

## Input and output

| Call | Meaning |
|---|---|
| `Start(now)` | Queue the identification string. |
| `Receive(bytes, now)` | Bytes from the peer. They are copied. |
| `ReceiveEndOfStream(now)` | The peer closed the transport. |
| `Advance(now)` | Run what is due at `now`. |
| `Output`, `ConsumeOutput(n)` | Bytes to write to the peer, and how many were written. |
| `TryReadEvent` | The next event. |
| `NextDeadline` | When `Advance` must be called even if nothing arrives, or none. |

After any call, the caller writes `Output`, reads events until there are none and re-reads `NextDeadline`.

## Time

Time is a duration measured from an origin the caller chooses, and never goes backwards. Commands act at the time of the latest
`Start`, `Receive` or `Advance`. Deadlines cover rekeying by time, keepalives, the authentication timeout, a client's pace for what is
typed ([client.md](client.md#keystroke-timing); this deadline comes every 20 ms while someone types) and the short wait for a peer's `KEXINIT`
([transport.md](transport.md)). Rekeying by bytes
or packets needs no clock.

Wall-clock questions (certificate validity, `expiry-time=` in `authorized_keys`) are answered by the host key verifier and the
authenticator, outside the engine.

## Decisions

Some events ask a question. For most the engine then stops processing input (`IsInputPaused`) until the matching command answers it, so
nothing that depends on the answer is handled early, and the runtime can do the work asynchronously. After answering, call
`Receive` with an empty span, or with more bytes, to continue.

| Event | Role | Answered by |
|---|---|---|
| `HostKeyVerificationRequired` | client | `AcceptHostKey`, `RejectHostKey` |
| `SignatureRequired` | both | `ProvideSignature`, `FailSignature` |
| `PasswordRequired` | client | `ProvidePassword`, `SkipCredential` |
| `PasswordChangeRequired` | client | `ProvideNewPassword`, `SkipCredential` |
| `KeyboardInteractivePrompted` | client | `RespondToPrompts`, `SkipCredential` |
| `GssapiTokenRequired` | client | `ProvideGssapiToken`, `SkipCredential` |
| `GssapiTokenReceived` | server | `AcceptGssapiToken`, `FailGssapi` |
| `GssapiMicReceived` | server | `CompleteGssapi`, `FailGssapi` |
| `AuthenticationRequested` | server | `AcceptAuthentication`, `AcceptPublicKey`, `AcceptPartialAuthentication`, `RejectAuthentication`, `SendPrompts`, `RequirePasswordChange` |
| `ChannelOpenRequested` | both | `AcceptChannel`, `RejectChannel` |
| `ChannelRequestReceived` (reply wanted) | both | `ReplyToChannelRequest` |
| `GlobalRequestReceived` (reply wanted) | both | `ReplyToGlobalRequest` |

`ChannelOpenRequested`, `ChannelRequestReceived` and `GlobalRequestReceived` do not pause input, so one slow decision does not
stall other channels; the engine sends request replies in the order the requests arrived, as RFC 4254 requires. All other rows
pause.

Other events report: `PeerIdentified`, `KeyExchangeCompleted`, `DebugReceived`, `PongReceived`, `BannerReceived`,
`Authenticated`, `ChannelOpened`, `ChannelOpenFailed`, `ChannelReplyReceived`, `ChannelDataReceived`, `ChannelWindowAvailable`,
`ChannelEofReceived`, `ChannelTimedOut` (a `ChannelTimeout` passed; the engine closes the channel), `ChannelClosed`,
`GlobalReplyReceived`, and last `ConnectionClosed`.

## Lifetime of data

An event and the memory it refers to are valid until the next call that reads events or input. `ChannelDataReceived`
objects are reused. Received channel data counts against the window until `ConsumeData` says it was handled; `SendData` returns how
much the peer's window and the output buffer accepted.

One rule bounds what a peer can make a connection hold. Channel data is charged to the window and the buffer limit until consumed
([connection.md](connection.md)). Everything else becomes events, and input is turned into events only up to about 256 KiB of
the peer's data, decompressed, before they are read; the rest waits as it arrived, and `TryReadEvent` takes it up once the queue
is empty, so look at `Output` and `NextDeadline` again when it returns false. Debug text is cut at 1024 characters and a signal
name at 64.

## Failures

A protocol violation, a failed negotiation or an expired deadline does not throw out of `Receive` or `Advance`. The engine queues
`SSH_MSG_DISCONNECT`, closes and raises `ConnectionClosed` carrying the typed exception. Commands that do not fit the current
state throw `InvalidOperationException`.

## Order and policy

The phases are identification, first key exchange, authentication and connection; a rekey does not leave the last two.
Authentication messages are accepted only from the authentication phase on, and connection messages only after authentication has
succeeded. A server engine is given the principal's policy when authentication is accepted and enforces it itself: a channel,
forward or request the policy does not grant is refused without reaching the application. A public key query without a signature
never authenticates.
