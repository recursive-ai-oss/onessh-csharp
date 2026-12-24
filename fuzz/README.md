# Fuzzing

`fuzz/OneSsh.Fuzz` holds the targets; SharpFuzz instruments the library and libFuzzer drives it.

| Target | Input | Surface and invariants |
|---|---|---|
| `messages` | a decoder pick, then a message body | every message decoder: only `SshProtocolException` escapes; what decodes re-encodes to a stable form |
| `transport` | a role, then what the peer sends, in pieces | identification, packet framing and key exchange messages: nothing escapes, nothing reaches the layers above, output stays bounded |
| `known_hosts` | a whole file | line parsing and host matching: nothing is thrown |
| `ssh_config` | a whole file, also included by itself | the parser and resolver: only `SshConfigurationException` escapes; nothing is read or run |
| `authorized_keys` | a whole file | option and key parsing: nothing is thrown, and no line yields a restriction wider than none at all |
| `signatures` | an algorithm pick, a public key blob, a signature blob | public key and signature verification before authentication: true or false, nothing throws |
| `socks` | what a SOCKS client sends | the proxy handshake: nothing is thrown, the outcome does not depend on how bytes arrive, a message stays under its bound |
| `x11` | an X setup message, an Xauthority file or a `DISPLAY` value | X11 forwarding: nothing is thrown, a setup stays under its bound and survives being written |
| `engine-server` | a handshake shape and policy, then a script | the whole engine as a server, through key exchange into login, channels, forwards and rekeys (below) |
| `engine-client` | a handshake shape, then a script | the whole engine as a client against a server that may say anything (below) |

    ONESSH_FUZZ_WORK=/path/outside/the/checkout \
    LIBFUZZER_DOTNET=/path/to/libfuzzer-dotnet SHARPFUZZ=/path/to/sharpfuzz \
    fuzz/run.sh messages 600

`dotnet run --project fuzz/OneSsh.Fuzz -- replay messages <file>...` reruns saved inputs. Run one fuzz process at a time.

## Long campaigns

Run a campaign as a series of chunks of at most 30 minutes, which leaves room for the build inside that time:

    fuzz/run.sh engine-server 1500

A chunk resumes where the last one stopped when it gets the same `ONESSH_FUZZ_WORK`: the corpus is kept under `corpus/<target>`
and grows, and the build under `bin` is redone from the current sources. Keep that directory on storage that outlives the
machine session, or copy `corpus/<target>` out after each chunk and back before the next. After each chunk, look in
`findings/<target>`, which is never emptied, and copy the log: `stat::number_of_executed_units` adds up across chunks and the
last `ft:` figure is the coverage reached. A crash ends the chunk; fix it, or the harness, before the next one. The peak memory
libFuzzer prints is that of its own host process, not of the .NET process under test.

## The engine targets

The other end of the wire is a real transport layer with nothing above it, so keys, sequence numbers and packet protection are
right and the script can send any message at all, also in the middle of a key exchange. The input's first bytes choose strict
key exchange or a peer without it, the key exchange method, the packet protection (AES-GCM, AES-CTR with HMAC plain or
encrypt-then-MAC, AES-CBC likewise, ChaCha20-Poly1305; one the build lacks falls back to AES-GCM), compression, rekeying by
bytes, and whether the handshake and login
are done for the script or left to it. Checked on every step:

- no channel, session or forward before authentication succeeds;
- no success without an accepted method, and no method a multi-step login does not allow at that step;
- sequence numbers reset at NEWKEYS exactly when both ends offer strict key exchange, and during the first key exchange nothing
  that exchange forbids is accepted;
- on a server, nothing beyond the `SshSessionPolicy`; on a client, nothing the server opens unasked, and nothing secret before
  the host key is accepted;
- memory, with the small limits the targets set (B = `MaxBufferedBytes` 64 KiB, P = the 35000-byte packet limit, C = 4 channels of
  S = 4 KiB packets): output held at most 2B + 2P + 4 KiB, input held at most B + 2P plus what one `Receive` call handed over, channel data charged (windows and unread
  bytes) at most B + C x S, channels at most C;
- nothing is thrown, apart from the documented exceptions of the commands the application gives.

Where a packet's length is encrypted the harness hands the receiver the first bytes and then reads the length it found, so that
each delivery is still one packet.
