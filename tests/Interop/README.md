# Interoperability matrix

Runs other SSH implementations, as programs, against this library. Linux only.

## Peers

One script per peer under [tools/peers](../../tools/peers) fetches a pinned release, checks its hash and builds it under a
directory you name, without root. Lay them out under one directory:

```
tools/peers/openssh.sh  PEERS/openssh-10.6p2 10.6p2    # also 9.9p2, 8.9p1, 7.4p1
tools/peers/dropbear.sh PEERS/dropbear
tools/peers/putty.sh    PEERS/putty
tools/peers/libssh.sh   PEERS/libssh
tools/peers/go.sh       PEERS/go
tools/peers/asyncssh.sh PEERS/asyncssh
tools/peers/russh.sh    PEERS/russh
```

SSH.NET needs no script: it is a package of this project, and runs as a second process of the driver.

## Running

```
dotnet run --project tests/Interop -- matrix --peers PEERS --work DIR --out results.jsonl
```

`--peer a,b`, `--direction client|server` and `--match text,text` (against the row name) filter; `--list` prints the rows. Every
row ends as one JSON line: the peer's version as it reports itself, the identification string and algorithms seen on the wire,
`pass`, `fail` or `na` with its reason, and the time. A row that has a line is not run again, so an interrupted run resumes;
`--retry-failed` runs the failed ones again. A failed row keeps its files under `DIR/r/`. Keep `DIR` short: it holds Unix
sockets. Neither it nor a directory above it may be writable by group or others, or the Dropbear server refuses the
`authorized_keys` in it. The X11 rows need `DISPLAY` and `xdpyinfo`.

The `gssapi-with-mic` rows need a realm in the environment and an OpenSSH built with GSS-API (`tools/peers/kerberos.sh`
builds one; put it in `PEERS` under a release's name):

```
env $(tools/peers/samba.sh DIR) INTEROP_REALM=ONESSH.TEST dotnet run --project tests/Interop -- matrix ... --match gssapi
```

`samba.sh` runs a Samba Active Directory domain controller from its published container image (Docker).

A row's name is `peer/direction/kind/name`. The direction names this library's side: `client` is our client against the peer's
server. The kinds are `feature`, `auth` and the algorithm categories. Every algorithm runs once with every peer in each
direction, and every feature with the default algorithms; a full product would add nothing.

The `pkcs11` rows need SoftHSM2: `ONESSH_SOFTHSM` names its installation (`bin/softhsm2-util`, the module under `lib/`) and
`SOFTHSM2_CONF`, set before the driver starts, a configuration with a token directory of its own. The `hostbased` rows need
bubblewrap, which gives OpenSSH a private configuration directory for its trust and host key; run the driver outside any
sandbox of your own, since bubblewrap does not nest. There are no rows for key revocation lists, which the unit tests check against OpenSSH, or for FIDO keys: the library
does not have them yet.

The `device` rows set OpenSSH 7.4 and Dropbear 2019.78 up as old network devices are: SHA-1 key exchange only, CBC only,
`hmac-sha1` only, `ssh-rsa` or `ssh-dss` host keys only. Each must fail with our defaults and then connect with exactly the
opt-in the error (or, for our server, the audit event) writes.

The `interop` workflow (`.github/workflows/interop.yml`, started by hand or by a push to `check/interop`) does all of this on
GitHub's machines, one job per peer, against the published OneCrypto.

## What a result means

- An algorithm row pins one name on our side, and on the peer's where it takes the option. It passes only when that name was
  negotiated, and is not applicable only when the peer did not offer it.
- `na` is never a pass. Its reason says whether the peer lacks the feature or only our driver for it does.
- A rekey row against OpenSSH also requires its log to show a second key exchange; other peers do not say, and there the
  evidence is that the transfer completed under a 1 MiB limit.

## Public servers

`servers --key FILE [user@]host ...` makes one login attempt per server with a key it does not know, taking any opt-in that a
negotiation error names, and records what was offered and negotiated. No account is needed.

## Observed

- asyncssh 2.25.0: `redirect()` of a subprocess fails ("read() called while another coroutine is already waiting") when writing
  pauses, as during a key exchange, so the driver moves the bytes itself.
- libssh 0.12.2, example server `ssh_server_fork`: the end of the client's input does not reach the command, with OpenSSH's client
  too (`echo hello | ssh ... cat` does not end), so rows against it read a known number of bytes instead. It can also stall on
  input beyond its first 32000-byte channel window, with libssh's own client too, so those rows send 16 KiB: they say nothing
  about bulk transfer.
- OpenSSH 7.4: `sshd` lists no `rsa-sha2` name in `server-sig-algs` and accepts those signatures; told
  `HostKeyAlgorithms rsa-sha2-512` it offers no host key; without privilege separation (run without root) it refuses
  Unix-socket forwarding. It lacks strict key exchange, so algorithm rows allow the Terrapin-vulnerable modes.
- The default build of the Dropbear 2026.95 server refuses X11 forwarding, to OpenSSH's client too.
- Dropbear `dbclient` (2019.78 and 2026.95) asks for no reply to `exec` or `shell`, and SSH.NET 2026.0.1 waits after the failure
  reply to `exec`: all need the channel closed to end, so this library's server closes it. Against OpenSSH 10.6p2 `sshd`, which
  leaves it open, `dbclient` 2026.95 waits, and also when a subsystem is refused. No client here asks for a second program on the
  channel. `dbclient` 2026.95 exits 0 when a server disconnects it for too many failed logins.
- OpenSSH 7.4 `ssh` cannot read an ECDSA key from a PKCS #11 token, so the token holds the RSA key.
- libssh 0.12.2 refuses to open a Unix-socket forward to a server whose identification does not say OpenSSH.
- Azure DevOps accepts any public key at authentication and refuses at the command.
