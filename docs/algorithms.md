# Algorithms

The default sets follow OpenSSH 10.6, as `ssh -G` (client) and `sshd -T` (server) of that release report them, with two
differences: `hmac-sha1` and `hmac-sha1-etm@openssh.com` are legacy here, and the post-quantum signature algorithm
`ssh-mldsa44-ed25519` is not supported.

A name is offered only when this platform can run it: in a browser fewer can ([below](#in-a-browser)). `SshAlgorithms.IsAvailable`
answers for one name.

## Default

Preferred first.

- **Key exchange:** `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (and `@openssh.com`), `curve25519-sha256` (and
  `@libssh.org`), `ecdh-sha2-nistp256`, `-nistp384`, `-nistp521`. A client also offers
  `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `group18-sha512`, `group14-sha256`; a server does not.
- **Host keys and user public keys:** the certificate forms of, then: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`,
  `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`,
  `rsa-sha2-512`, `rsa-sha2-256`.
- **Ciphers:** `chacha20-poly1305@openssh.com`, `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`, `aes128-ctr`,
  `aes192-ctr`, `aes256-ctr`.
- **MACs:** `umac-64-etm@openssh.com`, `umac-128-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`,
  `hmac-sha2-512-etm@openssh.com`, `umac-64@openssh.com`, `umac-128@openssh.com`, `hmac-sha2-256`, `hmac-sha2-512`.
- **Compression:** a client offers `none`; a server offers `none` and `zlib@openssh.com`. `zlib` can be named.

A security key may sign a login through a browser (`webauthn-sk-ecdsa-sha2-nistp256@openssh.com`). The server checks the
signature for the key's application and requires presence and verification as for any security key. It does not restrict the web
origin the browser names: any page that the authenticator will answer for that application can ask for the signature.

## Legacy

Off unless named (`+name` in `ssh_config`; `SshAlgorithms.Default(role).Add("name")` in code, where an unknown name throws)
or the `Legacy` set is chosen; a server offers them only when its operator does that. The set is the
default followed by:

- `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1`
- `ssh-rsa` (SHA-1) and its certificate, `ssh-dss`
- `aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `3des-cbc`
- `hmac-sha1`, `hmac-sha1-96`, `hmac-md5`, `hmac-md5-96`, each also `-etm@openssh.com`

CBC ciphers are here, and off by default, because of how they decrypt: the time taken to refuse a bad packet is not equalised (see
[transport](transport.md#bounds)). Turn them on only for a device that offers nothing else.

Never implemented: the `none` cipher and MAC, arcfour, blowfish, cast128 and twofish in CBC mode, `rijndael-cbc@lysator.liu.se`,
and group exchange moduli of 1024 bits or less for new connections.

`ssh-dss` is 1024-bit DSA with SHA-1, for equipment that has nothing else. A DSA key is read from a key file, as a host key or
a login key; an ssh-agent and a token are not used with one, and there are no `ssh-dss` certificates. It needs DSA in the
platform's cryptography.

A peer that offers only algorithms outside the configured set gives `SshNegotiationException`. Its message names everything
that is missing at once, one name of each kind: what to add to `SshAlgorithmPreferences` (to the default set, or to the
settings in use when they were changed) and, on a client, the `ssh_config` lines and the `onessh -o` options. Where the peer
offers several, ours of highest preference is named. A kind that nothing in this library would fix is reported first, with no
advice for the others. `Category`, `PeerOffer` and `OptIn` describe the first kind. A server cannot tell an old client what to
change, so its audit trail does: the refusal of the connection, and of an `ssh-rsa` login attempt, name what to add to
`SshServerSettings.Algorithms`.

An old device whose login is RSA with SHA-1 only refuses the key instead; that error says the same for
`PubkeyAcceptedAlgorithms`. In `ssh_config` and with `-o`, the host key and the login are separate keywords, so such a device
can take a second step.

An `ssh-rsa` (SHA-1) signature on a certificate is accepted only when the certificate authority algorithms name `ssh-rsa`.

OpenSSH 10.6 still offers every legacy algorithm here except `ssh-dss`.

## FIPS

Approved algorithms only, run by the platform's cryptographic module. Choosing the set does not make a process FIPS validated.

- **Key exchange:** `mlkem768nistp256-sha256` (offered where the platform has ML-KEM; its ML-KEM half runs there too) and the
  NIST-curve ECDH methods. Finite-field Diffie-Hellman is not in the set: the platform offers none.
- **Keys:** ECDSA on the NIST curves and `rsa-sha2-256/512`, with certificates.
- **Ciphers:** AES-GCM and AES-CTR. **MACs:** HMAC-SHA-2.

Host key rotation leaves out keys the set does not allow, so no Ed25519 key is used to sign or verify.

What is composed outside the platform module, from the module's own primitives:

- AES-CTR: OneCrypto builds the counter mode on the platform's AES block function.
- The SSH key derivation (RFC 4253 section 7.2) and the hybrid secret's hash run on the platform's SHA-2; the module's own
  SSH KDF is not used.

Outside a connection's own cryptography, and not covered by the set:

- `SshPasswordList` hashes passwords with Argon2id in managed code. Use another authenticator where that matters.
- Encrypted OpenSSH private key files are opened with bcrypt_pbkdf in managed code.
- Reading an Ed25519 key file runs managed code, even if the key is then never offered.

## Strict key exchange

Strict key exchange is always offered. When the peer does not support it, `chacha20-poly1305@openssh.com` and CBC with
encrypt-then-MAC are dropped, because the Terrapin attack applies to them, unless
`SshAlgorithmPreferences.AllowTerrapinVulnerableModes` is set.

## In a browser

The browser runtime provides hashes, HMAC-SHA and random numbers only. There the managed primitives are offered: ML-KEM,
sntrup761, curve25519 and finite-field key exchange, `chacha20-poly1305@openssh.com`, and Ed25519, ECDSA and RSA host keys,
which OneCrypto verifies itself. NIST-curve ECDH, AES in every mode, UMAC, `ssh-dss` and WebAuthn signatures are not
available, and neither is signing with an RSA or ECDSA private key. See [browser.md](browser.md).
