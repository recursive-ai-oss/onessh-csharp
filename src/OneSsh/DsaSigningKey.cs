using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh;

/// <summary>A key that signs <c>ssh-dss</c> (RFC 4253 §6.6). <see cref="SignatureSpec"/> has no DSA scheme, so such a key hands
/// out the whole SSH signature blob instead.</summary>
internal interface ISshDsaKey
{
    ValueTask<byte[]> SignSshAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken);
}

/// <summary>A DSA private key from a key file, for old equipment that knows no other key type.</summary>
internal sealed class DsaSigningKey : ISigningKey, ISshDsaKey, IDisposable
{
    private static readonly CryptoPolicy Policy = CryptoPolicy.Standard with { AllowSshDss = true };

    private readonly PrivateKeyInfo _key;

    public DsaSigningKey(PrivateKeyInfo key)
    {
        // A traditional key file holds the public value, but the PKCS #8 form made from it does not.
        using DSA dsa = DSA.Create();
        dsa.ImportPkcs8PrivateKey(key.Encoded, out _);
        PublicKey = PublicKeyInfo.Parse(dsa.ExportSubjectPublicKeyInfo());
        _key = PrivateKeyInfo.Parse(key.Encoded);
    }

    public PublicKeyInfo PublicKey { get; }

    public KeyCapabilities Capabilities => KeyCapabilities.Sign;

    public SignatureSpec DefaultSpec => throw new NotSupportedException("A DSA key signs for SSH only.");

    public bool Supports(SignatureSpec spec) => false;

    public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec) => throw new NotSupportedException("A DSA key signs for SSH only.");

    public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("A DSA key signs for SSH only.");

    public ValueTask<byte[]> SignSshAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(SshDsa.Sign(_key, data.Span, Policy));
    }

    public void Dispose() => _key.Dispose();
}
