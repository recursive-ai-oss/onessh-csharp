# Host key trust

The client trusts no server key it has no reason to. The verdict is one of trusted, unknown, mismatch and revoked; only
trusted continues. The file format is that of sshd(8), SSH_KNOWN_HOSTS FILE FORMAT, with the patterns of ssh_config(5).
Statements marked "observed" were settled by running OpenSSH 10.6.

## Lines

`[marker] hosts keytype base64-key [comment]`, fields separated by spaces or tabs.

- Blank lines and `#` comments are ignored.
- Markers are `@cert-authority` and `@revoked`, spelled exactly; a line with any other marker is ignored (observed).
- A line is ignored when the key is not base64, does not name the line's key type, or is a key of a known type that does not
  parse (observed). Lines over 64 KiB are ignored, and files over 64 MiB are refused.
- A well-formed key of a type this library cannot use still counts as a key on file for the host.
- `hosts` is a comma-separated list of patterns (`*`, `?`, `!` negation: a matching negated pattern rejects the line), or one
  hashed name `|1|salt|HMAC-SHA1(salt, name)`.

## Names

The name looked up is the host as the caller gave it, lower-cased: `host` for port 22, `[host]:port` otherwise. Patterns
match without regard to case (observed). The address is looked up beside it only under `CheckHostIP yes`
([ssh-config.md](ssh-config.md#checkhostip)).

For a port other than 22, lines for the bare name also apply, but only to trust a key, to revoke one or to name a certificate
authority; a different key there is another server's and leaves this one unknown (observed).

## Verdict

In this order, over all files together:

1. A `@revoked` line matching the host with the presented key, or with the authority that signed the certificate: revoked.
2. A certificate was presented and a `@cert-authority` line matches the host: the certificate alone decides. It must be
   signed by one of those authorities and pass the checks below; otherwise mismatch, even if a plain line holds the certified
   key. `ssh` falls back to the plain key here; this library does not.
3. A plain line for the name holds the key: trusted. The name has plain lines but none holds it, whatever the key types:
   mismatch.
4. A plain line for the bare name holds the key (other ports): trusted.
5. Otherwise unknown. A certificate with no authority on file is judged as its plain key.

A host certificate is good when it is a host certificate for the presented key, the authority's signature verifies (never
`ssh-rsa`), the time is within its validity, it has no critical option, and one of its principals matches the lower-cased host
name. Principals may use `*` and `?` and are compared with case; a certificate with no principals is refused (all observed).

## Verifiers

| Verifier | Trusted | Refuses |
|---|---|---|
| `KnownHosts(files)` | as above | as above; never writes |
| `AcceptNew(file)` | as above, and records a host that is new | as above |
| `Fingerprint`, `PublicKey` | the pinned key | any other key: mismatch |
| `CertificateAuthorities` | a good certificate of a listed authority | a bad one of theirs: mismatch; anything else: unknown |
| `Callback` | the application's answer | |
| `Combine` | any part trusts and none refuses | any mismatch or revoked; revoked wins. Several pins count as one |
| `AcceptAnyInsecure` | everything | nothing |

With both `UserKnownHostsFile` and `GlobalKnownHostsFile` set to `none`, a configured connection reads no file, and every host
is unknown. `RevokedHostKeys` ([ssh-config.md](ssh-config.md#host-keys-and-sockets)) is checked before any of these.

A host is **new** when no plain line names it and no authority on file covers it. So `AcceptNew` never adds a second key, and
does not record the plain key of a host that should present a certificate (`ssh` with `accept-new` does). Inside `Combine` it
records only a key that no other part vouches for. `AcceptNew` without a path needs a home directory.

A host that is an address is looked up in its usual form, as ssh does (observed against OpenSSH 10.6): a line spelled
`127.1` or `0:0:0:0:0:0:0:1` is not that host's. A final dot (`127.0.0.1.`) is taken either way, and a `@revoked` line
holds in every spelling.

A revoked key and a refused host certificate are errors of their own (`Revoked`, `CertificateProblem`), and their text never
suggests changing the line that refused them.

A fingerprint does not say its key's type, and a server with several host keys shows only one. When a `Fingerprint` pin meets
another key, the client connects again (over a new transport, before any login) once for each other key type, asking for that
type alone. Each key shown is put to the verifier as before, so only the pinned key is ever accepted; if none is, the first
mismatch is thrown. A network error during those attempts is thrown as itself. This costs extra connections, which a server's
limits count. A connection over a stream the caller opened cannot be made again. `PublicKey` names the type and needs none of
this.

## Algorithm order

`SshHostKeyVerifiers.OrderHostKeyAlgorithms` moves the algorithms of the keys on file, plain and certificate forms, and every
certificate algorithm when an authority covers the host, ahead of the rest before key exchange.

## Writing

A change is written to a new file which is renamed over the old one, so a reader never sees part of a line. Content,
permissions and symbolic links are kept; a new file has mode 0600 and a directory created for it 0700. A write goes to the file a read finds, and follows a
link, of a folder too, only when it belongs to this user or root; otherwise it fails (Linux and macOS). Writers of this library
are ordered by a `known_hosts.lock` file left beside it. `ssh` takes no lock: what it appends during a rewrite is carried over,
except in the instant between the last check and the rename. Devices such as `/dev/null` are not written. New lines are
`name keytype key`, with the name hashed on request.

## Host key rotation

`SshHostKeyRotation.Plan` takes the user's lines and the keys the server has **proved** it holds (`hostkeys-00@openssh.com`,
draft-miller-sshm-hostkey-update) and says what to add and remove. It follows what OpenSSH does (observed, `UpdateHostKeys`):
nothing changes unless the key that authenticated the server is on a line for exactly this host and port; nor when a marker or
wildcard line matches the host, a key to add or remove is also listed under another name, a proven key is revoked, or a line to
remove lists several names. Keys of unusable types are left alone. The proven keys must be the server's whole set: a usable key left out counts as retired. `AcceptNew` and `KnownHostsUpdating` apply the plan to the first file; `KnownHosts` does not write.

A server key whose type no configured host key algorithm can use is neither proved nor kept: it counts as retired, as with
`ssh` (observed against OpenSSH 10.6 with `HostKeyAlgorithms` restricted). A server announces only the keys its own host key
algorithms can use.

The client acts on the announcement that follows login, once per connection:

- A verifier is asked whether it would record anything (`ISshHostKeyVerifier.WantsHostKeyProofAsync`; no by default). Only then
  is the server asked to prove that it holds the keys (`hostkeys-prove-00@openssh.com`), each with a signature over the request
  name, the session identifier and the key. RSA keys must sign with SHA-2. One missing or wrong signature, or anything after the
  last, changes nothing and does not end the connection. Removing a retired key needs no new proof.
- Servers that authenticated with a certificate are left alone, as are hosts vouched for by a pin, an authority, a callback or
  any combination with one. Nothing is recorded on the connection on which `AcceptNew` first wrote the host down, and a key that
  any of the files revokes is never added. (Observed: `ssh` 10.6p2 also updates nothing on the first connection, and writes a
  file named with `UserKnownHostsFile` only when `UpdateHostKeys` is set.)
- The one-line calls follow `UpdateHostKeys` (ssh_config(5)): `yes` is `KnownHostsUpdating` (or `AcceptNew` when
  `StrictHostKeyChecking` asks for it), `no` records nothing new. `ask` also records nothing: a program has nobody to ask, and
  `ssh` 10.6p2 in batch mode or without a terminal updates nothing (observed). Without a user file nothing is written.
- A `KnownHostsCommand` does not turn rotation off: the update applies when the user's file holds the server's key, and
  nothing is written for a server that only the command vouches for (observed with `ssh` 10.6p2). A key the command revokes
  is never added.
- An announcement of more than 32 keys, a key over 8 KiB, an unreadable key of a usable type or an RSA key under the minimum
  size changes nothing. Keys of unknown types are skipped.
- Closing a connection waits up to two seconds for an update under way.
