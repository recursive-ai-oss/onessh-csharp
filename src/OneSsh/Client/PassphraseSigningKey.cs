using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A key file that is opened when it first has to sign, so that the passphrase is asked only for a key the server
/// accepts. The opened key is kept until disposal.</summary>
internal sealed class PassphraseSigningKey(
    KeyFile file, SshPublicKey publicKey, Func<CancellationToken, ValueTask<char[]?>> passphrase,
    int attempts = PassphraseSigningKey.DefaultAttempts) : ISigningKey, ISshDsaKey
{
    // ssh_config(5) NumberOfPasswordPrompts.
    internal const int DefaultAttempts = 3;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private ISigningKey? _opened;
    private bool _disposed;

    public PublicKeyInfo PublicKey { get; } = publicKey.ToPublicKeyInfo();

    public KeyCapabilities Capabilities => KeyCapabilities.Sign;

    public SignatureSpec DefaultSpec => publicKey.Type == SshKeyType.Rsa
        ? SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512)
        : SignatureSpec.DefaultFor(PublicKey);

    public bool Supports(SignatureSpec spec) =>
        publicKey.Type == SshKeyType.Rsa ? spec.Kind == SignatureKind.RsaPkcs1 : spec.Kind == DefaultSpec.Kind;

    public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, SignatureSpec spec, CancellationToken cancellationToken = default)
    {
        ISigningKey opened = await OpenedAsync(cancellationToken).ConfigureAwait(false);
        return await opened.SignAsync(data, spec, cancellationToken).ConfigureAwait(false);
    }

    // The file is opened once; signing itself is left to the opened key, which may be used by several connections at once.
    private async ValueTask<ISigningKey> OpenedAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _opened ??= await OpenAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask<byte[]> SignSshAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        ISshDsaKey dsa = await OpenedAsync(cancellationToken).ConfigureAwait(false) as ISshDsaKey
            ?? throw new CryptographicException("The key file does not hold a DSA key.");
        return await dsa.SignSshAsync(data, cancellationToken).ConfigureAwait(false);
    }

    public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec) => SignAsync(data.ToArray(), spec).AsTask().GetAwaiter().GetResult();

    public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("Only whole messages are signed.");

    public void Dispose()
    {
        _disposed = true;
        (_opened as IDisposable)?.Dispose();
        file.Dispose();
    }

    // A public key read from beside an encrypted file may belong to another key.
    private ISigningKey Matching(ISigningKey opened)
    {
        if (SshPublicKey.FromPublicKeyInfo(opened.PublicKey).Equals(publicKey))
        {
            return opened;
        }

        (opened as IDisposable)?.Dispose();
        throw new CryptographicException("The key file and the public key beside it do not belong together.");
    }

    private async ValueTask<ISigningKey> OpenAsync(CancellationToken cancellationToken)
    {
        if (!file.IsEncrypted)
        {
            return file.Open(default);
        }

        for (int attempt = 1; ; attempt++)
        {
            char[] typed = await passphrase(cancellationToken).ConfigureAwait(false)
                ?? throw new OperationCanceledException("No passphrase was given for the key.");
            try
            {
                return Matching(file.Open(typed));
            }
            catch (PkcsPasswordException) when (attempt < attempts)
            {
            }
            finally
            {
                Array.Clear(typed);
            }
        }
    }
}
