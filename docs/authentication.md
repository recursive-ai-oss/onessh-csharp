# User authentication

RFC 4252 and RFC 4256, inside the protocol engine, for both roles. Events and the commands that answer them are listed in
[core.md](core.md).

## Client

The client asks for `ssh-userauth`, then sends `none` to learn which methods the server allows. Credentials are used in the order
given, skipping those whose method the server does not currently allow; each is used once. A partial success moves on to the next
credential. When none is left the connection closes with `SshAuthenticationException`, which lists the methods tried and allowed.

- **Public keys** are first offered without a signature; the signature is asked for only after the server accepts the key. A signer
  that fails, or answers with another algorithm, is passed over.
- **RSA** uses the first of the preferred algorithms that the server's `server-sig-algs` lists, and none if it lists none of them.
  Without `server-sig-algs` each preferred algorithm is tried in turn. So it is when the list names `ssh-rsa` and none of
  the preferred ones: OpenSSH 7.4's server sends such a list and accepts `rsa-sha2-256` and `rsa-sha2-512`.
  `ssh-rsa` (SHA-1) is used only when named.
- **Host-bound** public key authentication (`PROTOCOL`, `publickey-hostbound-v00@openssh.com`) is used when the server
  advertises it.
- **Kerberos** (`gssapi-with-mic`): see below.

`SUCCESS` is accepted only as the answer to a request that can succeed: before any request, during a key query, or while the
caller is being asked for something, it is a protocol error. A server may send at most 64 banners of 64 Ki characters in total,
and 64 rounds of prompts or password changes per credential.

## Kerberos

`gssapi-with-mic` (RFC 4462 §3) logs in with the ticket the process already holds (`kinit`, or the system's sign-in), through
.NET's `NegotiateAuthentication`. There is no GSS-API key exchange. Only the Kerberos 5 mechanism is offered and accepted,
never NTLM or SPNEGO, and only contexts that can protect a message, so every login is bound to the session by a MIC (§3.5).

| System | Needs |
|---|---|
| Linux | `libgssapi_krb5.so.2` (package `libgssapi-krb5-2` or `krb5-libs`), loaded when first used |
| macOS | the system's GSS framework |
| Windows | the system's Kerberos (SSPI) |
| Browser, Android, iOS | not available |

Where it is not available, the client passes the credential over and the server authenticators throw
`PlatformNotSupportedException`. Only Linux with MIT Kerberos has been tested; Windows, macOS, Active Directory and Samba
have not.

### Client

- `SshGssapiCredential` asks for a ticket for `host/<SshClientSettings.Host>`, the name given by the caller or by `HostName`
  in `ssh_config`. No name is looked up to build it, and with an IP address the credential is passed over unless
  `TargetName` names the service. The system's Kerberos library may still canonicalize the name through DNS;
  `dns_canonicalize_hostname = false` in `krb5.conf` stops that (RFC 4462 §7.1).
- The ticket is forwarded to the server only with `DelegateCredentials` (`GSSAPIDelegateCredentials`), and must be forwardable.
- Mutual authentication is requested, although §3.4 says it should not be: `sshd` 10.6 refuses a login without it
  (observed). The server's host key is checked all the same.
- With no ticket, an expired one, an unknown service or realm, or a KDC that does not answer within 30 seconds, the next
  credential is tried. The reason is added to the `SshAuthenticationException` if none succeeds.
- The `Ssh.*` calls use it when `GSSAPIAuthentication yes` applies (the default is `no`, as in `ssh`; some distributions set
  it for every host). It is tried before public keys, unless `PreferredAuthentications` lists `publickey` first.

### Server

- `SshAuthenticators.Kerberos(realms)` accepts `user@REALM` as `user` for the realms named, and nothing else: no other realm,
  no instance such as `user/admin`, no other spelling. `SshAuthenticators.Kerberos(authorize)` lets the application map the
  proven principal and the requested user name to a principal of its own, or refuse.
- The keys come from the keytab (`KRB5_KTNAME`, or `/etc/krb5.keytab`) or the Windows machine account. **A ticket for any
  service whose key the keytab holds is accepted**, as with `GSSAPIStrictAcceptorCheck no` of `sshd`: .NET offers no way to
  require the `host/` service. Give the server a keytab holding its `host/` keys only.
- Delegated credentials are not stored or passed to sessions.
- The application is only asked after the MIC has been verified. A refusal tells the client nothing about why; the audit event
  does.
- One exchange takes tokens of at most 64 KiB and at most 8 of them from the client; exchanges count against the request and
  failure limits below, and the authentication timeout ends one that stops half way.

## Server

Nothing authenticates without the application's answer to an `AuthenticationRequested` event. Public key and host-based signatures
are verified before the event (a key query carries none and can only be answered with PK_OK or a refusal). The engine answers
the following itself, with an ordinary failure: methods that are not allowed or not known, key algorithms outside the public key
set, malformed keys, bad signatures, RSA keys under 1024 or over 16384 bits, certificates signed with an algorithm outside the
certificate authority set, host-bound requests naming another host key, passwords and prompt responses over 4096 bytes, and a
wrong number of prompt responses.

The application must still check:

- a certificate's authority, signature, type, validity period, principals and critical options;
- that a chain of methods was satisfied by different credentials, since the same key may be offered again after a partial
  success.

A security key signature must have the user presence flag unless the application accepts it with `allowAbsentUser`
(`no-touch-required`); the attempt carries the flags, so that `verify-required` can be checked too. Host-based signatures
always need presence. Each request the engine refuses by itself is reported as `AuthenticationAttemptRefused`, for audit logs.

After a partial success only the methods it names are accepted. A change of user name or service name between requests
disconnects, so nothing established for one user can carry over to another.

### Limits

| Limit | Value |
|---|---|
| Failed attempts before disconnecting | `SshLimits.MaxAuthenticationAttempts`, default 6. The first refused `none` is free; partial successes are not failures. |
| Requests and prompt responses in all | the larger of 64 and eight times the above |
| Time to authenticate | `SshLimits.AuthenticationTimeout`, default 120 s from the start of the connection; zero or less turns it off |
| User name | 1024 bytes |
| Prompts per request | 64 |

Failed attempts are counted per connection only: a client that connects again starts from zero, and no account is ever locked.
To slow down or lock out someone guessing passwords across connections, keep that count in your authenticator.

The time limit applies to a client too, and includes the time its caller takes to type a password.

### Not revealing which users exist

For a given connection state, every refusal is the same bytes: the allowed methods and no partial success. An unknown user, a wrong
key and a wrong password are not told apart by shape or order, and the engine treats every user name the same.

Not covered:

- **Timing.** How long the application takes to decide is its own; verify passwords at the same cost for unknown users.
- **What the application chooses to send.** Prompts, password change requests and partial success must not depend on whether the
  user exists.
- A client that holds a key can learn that the key is accepted for a user name, as RFC 4252 §7 intends.
