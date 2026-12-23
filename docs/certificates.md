# Certificates and revocation lists

OpenSSH certificates let a server trust an authority instead of a list of keys, and a client do the same for hosts. A key
revocation list (KRL) takes keys and certificates back. Both are OpenSSH's formats, so what is made here works with OpenSSH and
the other way round.

## Using them

| Where | What |
|---|---|
| A server's users | `SshAuthenticators.CertificateAuthorities`, or `cert-authority` in `authorized_keys` ([server.md](server.md)) |
| A server's revoked keys | `SshAuthenticators.RevokedKeys`, `onessh serve --revoked-keys` ([server.md](server.md#revoked-keys)) |
| A client's hosts | `@cert-authority` and `@revoked` lines of `known_hosts` ([known-hosts.md](known-hosts.md)) |
| A client's revoked host keys | `RevokedHostKeys` ([ssh-config.md](ssh-config.md#host-keys-and-sockets)) |

## From the command line

`onessh keygen` signs and shows certificates and makes and asks revocation lists ([tool.md](tool.md#onessh-keygen)).

## From code

The formats are OneCrypto's, in `RecursiveAI.OneCrypto.Wire.Ssh`, which OneSsh depends on; use it directly:
`SshCertificateBuilder` signs with any `ISigningKey` (a key file, an agent, a PKCS #11 token), `SshCertificate` reads, and
`SshKrlBuilder` and `SshKrl` make, read and ask revocation lists.

```csharp
using ISigningKey authority = SshKeyFile.Load("ca", passphrase);
var builder = new SshCertificateBuilder(SshPublicKey.ParseAuthorizedKey(File.ReadAllText("user.pub")), SshCertificateType.User)
{
    KeyId = "alice's laptop",
    Serial = 17,
    ValidBefore = DateTimeOffset.UtcNow.AddDays(7),
};
builder.Principals.Add("alice");
foreach (SshCertificateOption extension in SshCertificateOption.StandardUserExtensions)
{
    builder.Extensions.Add(extension);
}

File.WriteAllText("user-cert.pub", builder.Sign(authority).ToLine() + "\n");

// Later: take it back.
var revoked = new SshKrlBuilder();
revoked.RevokeSerial(SshPublicKey.FromPublicKeyInfo(authority.PublicKey), 17);
File.WriteAllBytes("revoked.new", revoked.Build().Encoded.ToArray());
File.Move("revoked.new", "revoked", overwrite: true);
```

`SshKrlBuilder.From(list)` starts from an existing list, with the next version number. A list is not signed: get it to where it
is used over a channel you trust.
