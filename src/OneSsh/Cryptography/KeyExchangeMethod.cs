using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Cryptography;

/// <summary>Which messages carry a key exchange method.</summary>
internal enum KexWireFormat
{
    /// <summary>KEXDH_INIT/REPLY with mpint values (RFC 4253 §8).</summary>
    DiffieHellman,

    /// <summary>KEX_ECDH_INIT/REPLY with string values (RFC 5656, RFC 8731, the hybrid drafts).</summary>
    Ecdh,

    /// <summary>The group exchange messages of RFC 4419, then mpint values.</summary>
    GroupExchange,
}

/// <summary>A finite-field group, as big-endian magnitudes.</summary>
internal sealed record DhGroup(ReadOnlyMemory<byte> Prime, ReadOnlyMemory<byte> Generator);

/// <summary>A key exchange method. Public values are the content of the wire string, or the magnitude of the mpint for
/// Diffie-Hellman. The shared secret K is written already encoded as it enters the exchange hash and key derivation: an mpint for
/// classical methods, a string for hybrids.</summary>
internal abstract class KeyExchangeMethod
{
    public abstract string Name { get; }

    public abstract HashAlgorithmName Hash { get; }

    public abstract KexWireFormat Format { get; }

    /// <summary>Starts the client side; <paramref name="group"/> is set only for group exchange.</summary>
    public abstract ClientKeyExchange CreateClient(DhGroup? group = null);

    /// <summary>Starts the server side.</summary>
    public abstract ServerKeyExchange CreateServer(DhGroup? group = null);

    /// <summary>The method for a negotiated name.</summary>
    public static KeyExchangeMethod Create(string name) => name switch
    {
        "mlkem768x25519-sha256" => new HybridMlKemMethod(name, static () => new X25519Share(), platformKem: false),
        // The FIPS set's hybrid: its ML-KEM runs on the platform's module too.
        "mlkem768nistp256-sha256" => new HybridMlKemMethod(name, static () => new EcdhShare(ECCurve.NamedCurves.nistP256, 32), platformKem: true),
#if ONECRYPTO_SNTRUP761
        "sntrup761x25519-sha512" or "sntrup761x25519-sha512@openssh.com" => new HybridSntrupMethod(name),
#endif
        "curve25519-sha256" or "curve25519-sha256@libssh.org" => new ClassicalEcdhMethod(name, HashAlgorithmName.SHA256, static () => new X25519Share()),
        "ecdh-sha2-nistp256" => new ClassicalEcdhMethod(name, HashAlgorithmName.SHA256, static () => new EcdhShare(ECCurve.NamedCurves.nistP256, 32)),
        "ecdh-sha2-nistp384" => new ClassicalEcdhMethod(name, HashAlgorithmName.SHA384, static () => new EcdhShare(ECCurve.NamedCurves.nistP384, 48)),
        "ecdh-sha2-nistp521" => new ClassicalEcdhMethod(name, HashAlgorithmName.SHA512, static () => new EcdhShare(ECCurve.NamedCurves.nistP521, 66)),
#if ONECRYPTO_FFDH
        "diffie-hellman-group1-sha1" => new ModpMethod(name, HashAlgorithmName.SHA1, FiniteFieldDhGroup.LegacyModp1024),
        "diffie-hellman-group14-sha1" => new ModpMethod(name, HashAlgorithmName.SHA1, FiniteFieldDhGroup.Modp2048),
        "diffie-hellman-group14-sha256" => new ModpMethod(name, HashAlgorithmName.SHA256, FiniteFieldDhGroup.Modp2048),
        "diffie-hellman-group16-sha512" => new ModpMethod(name, HashAlgorithmName.SHA512, FiniteFieldDhGroup.Modp4096),
        "diffie-hellman-group18-sha512" => new ModpMethod(name, HashAlgorithmName.SHA512, FiniteFieldDhGroup.Modp8192),
        "diffie-hellman-group-exchange-sha1" => new GroupExchangeMethod(name, HashAlgorithmName.SHA1),
        "diffie-hellman-group-exchange-sha256" => new GroupExchangeMethod(name, HashAlgorithmName.SHA256),
#endif
        _ => throw new NotSupportedException($"The key exchange method {name} is not available in this build."),
    };
}

internal abstract class ClientKeyExchange : IDisposable
{
    public abstract ReadOnlyMemory<byte> PublicKey { get; }

    /// <summary>Derives the secret. False means the server's value is invalid and the exchange must fail.</summary>
    public abstract bool TryComplete(ReadOnlySpan<byte> serverPublicKey, SshWriter encodedSharedSecret);

    public abstract void Dispose();
}

internal abstract class ServerKeyExchange : IDisposable
{
    /// <summary>Makes the reply value and derives the secret. False means the client's value is invalid.</summary>
    public abstract bool TryRespond(ReadOnlySpan<byte> clientPublicKey, out byte[] serverPublicKey, SshWriter encodedSharedSecret);

    public abstract void Dispose();
}

/// <summary>One ephemeral classical (elliptic curve) key share.</summary>
internal abstract class ClassicalShare : IDisposable
{
    public abstract int PublicKeySize { get; }

    public abstract int SecretSize { get; }

    public abstract void ExportPublicKey(Span<byte> destination);

    /// <summary>False when the peer's value is not a valid public key.</summary>
    public abstract bool TryDerive(ReadOnlySpan<byte> peerPublicKey, Span<byte> secret);

    public abstract void Dispose();
}

internal sealed class X25519Share : ClassicalShare
{
    private readonly X25519PrivateKey _key = X25519PrivateKey.Generate();

    public override int PublicKeySize => X25519.KeySize;

    public override int SecretSize => X25519.KeySize;

    public override void ExportPublicKey(Span<byte> destination) => _key.PublicKey.Export(destination);

    // RFC 8731 §3: a wrong length or an all-zero shared secret aborts the exchange.
    public override bool TryDerive(ReadOnlySpan<byte> peerPublicKey, Span<byte> secret) =>
        peerPublicKey.Length == X25519.KeySize
        && _key.TryDeriveSharedSecret(X25519PublicKey.FromBytes(peerPublicKey), secret)
        && secret.ContainsAnyExcept((byte)0);

    public override void Dispose() => _key.Dispose();
}

internal sealed class EcdhShare : ClassicalShare
{
    private readonly ECCurve _curve;
    private readonly ECDiffieHellman _key;
    private readonly int _fieldSize;

    public EcdhShare(ECCurve curve, int fieldSize)
    {
        _curve = curve;
        _fieldSize = fieldSize;
        _key = ECDiffieHellman.Create(curve);
    }

    // RFC 5656 §4: uncompressed points, 0x04 || X || Y.
    public override int PublicKeySize => 1 + (2 * _fieldSize);

    public override int SecretSize => _fieldSize;

    public override void ExportPublicKey(Span<byte> destination)
    {
        ECParameters parameters = _key.ExportParameters(false);
        destination[0] = 4;
        parameters.Q.X!.CopyTo(destination[1..]);
        parameters.Q.Y!.CopyTo(destination[(1 + _fieldSize)..]);
    }

    public override bool TryDerive(ReadOnlySpan<byte> peerPublicKey, Span<byte> secret)
    {
        if (peerPublicKey.Length != PublicKeySize || peerPublicKey[0] != 4)
        {
            return false;
        }

        try
        {
            // The platform rejects a point that is not on the curve (RFC 5656 §4).
            using var peer = ECDiffieHellman.Create(new ECParameters
            {
                Curve = _curve,
                Q = new ECPoint { X = peerPublicKey.Slice(1, _fieldSize).ToArray(), Y = peerPublicKey[(1 + _fieldSize)..].ToArray() },
            });
            byte[] raw = _key.DeriveRawSecretAgreement(peer.PublicKey);
            raw.CopyTo(secret);
            CryptographicOperations.ZeroMemory(raw);
            return true;
        }
        // Windows reports a point off the curve as PlatformNotSupportedException. The constructor already made a key on
        // this curve, so the platform has it and what it refuses is the point.
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    public override void Dispose() => _key.Dispose();
}

/// <summary>curve25519-sha256 (RFC 8731) and ecdh-sha2-nistp* (RFC 5656 §4): K is an mpint.</summary>
internal sealed class ClassicalEcdhMethod(string name, HashAlgorithmName hash, Func<ClassicalShare> share) : KeyExchangeMethod
{
    public override string Name => name;

    public override HashAlgorithmName Hash => hash;

    public override KexWireFormat Format => KexWireFormat.Ecdh;

    public override ClientKeyExchange CreateClient(DhGroup? group = null) => new Client(share());

    public override ServerKeyExchange CreateServer(DhGroup? group = null) => new Server(share());

    private static bool Derive(ClassicalShare share, ReadOnlySpan<byte> peer, SshWriter encoded)
    {
        Span<byte> secret = stackalloc byte[66]; // the largest field size, P-521
        secret = secret[..share.SecretSize];
        bool ok = share.TryDerive(peer, secret);
        if (ok)
        {
            encoded.WriteMpint(secret);
        }

        CryptographicOperations.ZeroMemory(secret);
        return ok;
    }

    private sealed class Client : ClientKeyExchange
    {
        private readonly ClassicalShare _share;
        private readonly byte[] _public;

        public Client(ClassicalShare share)
        {
            _share = share;
            _public = new byte[share.PublicKeySize];
            share.ExportPublicKey(_public);
        }

        public override ReadOnlyMemory<byte> PublicKey => _public;

        public override bool TryComplete(ReadOnlySpan<byte> serverPublicKey, SshWriter encodedSharedSecret) =>
            Derive(_share, serverPublicKey, encodedSharedSecret);

        public override void Dispose() => _share.Dispose();
    }

    private sealed class Server(ClassicalShare share) : ServerKeyExchange
    {
        public override bool TryRespond(ReadOnlySpan<byte> clientPublicKey, out byte[] serverPublicKey, SshWriter encodedSharedSecret)
        {
            serverPublicKey = new byte[share.PublicKeySize];
            share.ExportPublicKey(serverPublicKey);
            return Derive(share, clientPublicKey, encodedSharedSecret);
        }

        public override void Dispose() => share.Dispose();
    }
}

/// <summary>ML-KEM-768 with X25519 or P-256 (draft-ietf-sshm-mlkem-hybrid-kex §2): C_INIT = C_PK2 || C_PK1,
/// S_REPLY = S_CT2 || S_PK1, K = SHA-256(K_PQ || K_CL) as a string.</summary>
internal sealed class HybridMlKemMethod(string name, Func<ClassicalShare> share, bool platformKem) : KeyExchangeMethod
{
    private const MlKemSet Set = MlKemSet.MlKem768;

    public override string Name => name;

    public override HashAlgorithmName Hash => HashAlgorithmName.SHA256;

    public override KexWireFormat Format => KexWireFormat.Ecdh;

    public override ClientKeyExchange CreateClient(DhGroup? group = null) => new Client(share(), platformKem ? new PlatformKem() : new ManagedKem());

    public override ServerKeyExchange CreateServer(DhGroup? group = null) => new Server(share(), platformKem);

    private static void Combine(ReadOnlySpan<byte> secrets, SshWriter encoded)
    {
        Span<byte> k = stackalloc byte[SHA256.HashSizeInBytes]; // 32 bytes
        SHA256.HashData(secrets, k);
        encoded.WriteString(k);
        CryptographicOperations.ZeroMemory(k);
    }

    private sealed class Client : ClientKeyExchange
    {
        private readonly ClassicalShare _share;
        private readonly Kem _kem;
        private readonly byte[] _public;

        public Client(ClassicalShare share, Kem kem)
        {
            _share = share;
            _kem = kem;
            int kemSize = MlKemFips203.EncapsulationKeySize(Set);
            _public = new byte[kemSize + share.PublicKeySize];
            _kem.ExportEncapsulationKey(_public.AsSpan(0, kemSize));
            share.ExportPublicKey(_public.AsSpan(kemSize));
        }

        public override ReadOnlyMemory<byte> PublicKey => _public;

        public override bool TryComplete(ReadOnlySpan<byte> serverPublicKey, SshWriter encodedSharedSecret)
        {
            int ciphertextSize = MlKemFips203.CiphertextSize(Set);
            if (serverPublicKey.Length != ciphertextSize + _share.PublicKeySize)
            {
                return false;
            }

            byte[] secrets = new byte[MlKemFips203.SharedSecretSize + _share.SecretSize];
            try
            {
                if (!_kem.TryDecapsulate(serverPublicKey[..ciphertextSize], secrets.AsSpan(0, MlKemFips203.SharedSecretSize))
                    || !_share.TryDerive(serverPublicKey[ciphertextSize..], secrets.AsSpan(MlKemFips203.SharedSecretSize)))
                {
                    return false;
                }

                Combine(secrets, encodedSharedSecret);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secrets);
            }
        }

        public override void Dispose()
        {
            _share.Dispose();
            _kem.Dispose();
        }
    }

    private sealed class Server(ClassicalShare share, bool platformKem) : ServerKeyExchange
    {
        public override bool TryRespond(ReadOnlySpan<byte> clientPublicKey, out byte[] serverPublicKey, SshWriter encodedSharedSecret)
        {
            serverPublicKey = [];
            int kemSize = MlKemFips203.EncapsulationKeySize(Set);
            int ciphertextSize = MlKemFips203.CiphertextSize(Set);
            if (clientPublicKey.Length != kemSize + share.PublicKeySize)
            {
                return false;
            }

            byte[] secrets = new byte[MlKemFips203.SharedSecretSize + share.SecretSize];
            byte[] reply = new byte[ciphertextSize + share.PublicKeySize];
            try
            {
                Span<byte> ciphertext = reply.AsSpan(0, ciphertextSize);
                Span<byte> shared = secrets.AsSpan(0, MlKemFips203.SharedSecretSize);
                if (!(platformKem
                        ? PlatformKem.TryEncapsulate(clientPublicKey[..kemSize], ciphertext, shared)
                        : ManagedKem.TryEncapsulate(clientPublicKey[..kemSize], ciphertext, shared))
                    || !share.TryDerive(clientPublicKey[kemSize..], secrets.AsSpan(MlKemFips203.SharedSecretSize)))
                {
                    return false;
                }

                share.ExportPublicKey(reply.AsSpan(ciphertextSize));
                serverPublicKey = reply;
                Combine(secrets, encodedSharedSecret);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secrets);
            }
        }

        public override void Dispose() => share.Dispose();
    }

    /// <summary>The client's ML-KEM-768 key pair.</summary>
    private abstract class Kem : IDisposable
    {
        public abstract void ExportEncapsulationKey(Span<byte> destination);

        public abstract bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);

        public abstract void Dispose();
    }

    private sealed class ManagedKem : Kem
    {
        private readonly MlKemDecapsulationKey _key = MlKemDecapsulationKey.Generate(Set);

        public static bool TryEncapsulate(ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret) =>
            MlKemEncapsulationKey.TryFromBytes(Set, encapsulationKey, out MlKemEncapsulationKey? key)
            && key!.TryEncapsulate(ciphertext, sharedSecret);

        public override void ExportEncapsulationKey(Span<byte> destination) => _key.EncapsulationKey.Export(destination);

        public override bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) => _key.TryDecapsulate(ciphertext, sharedSecret);

        public override void Dispose() => _key.Dispose();
    }

    private sealed class PlatformKem : Kem
    {
        private readonly MLKem _key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        public static bool TryEncapsulate(ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret)
        {
            try
            {
                using var key = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, encapsulationKey);
                key.Encapsulate(ciphertext, sharedSecret);
                return true;
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        public override void ExportEncapsulationKey(Span<byte> destination) => _key.ExportEncapsulationKey(destination);

        public override bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            _key.Decapsulate(ciphertext, sharedSecret);
            return true;
        }

        public override void Dispose() => _key.Dispose();
    }
}

#if ONECRYPTO_SNTRUP761
/// <summary>sntrup761x25519-sha512 (draft-josefsson-ntruprime-ssh): the hybrid layout of ML-KEM with SHA-512.</summary>
internal sealed class HybridSntrupMethod(string name) : KeyExchangeMethod
{
    public override string Name => name;

    public override HashAlgorithmName Hash => HashAlgorithmName.SHA512;

    public override KexWireFormat Format => KexWireFormat.Ecdh;

    public override ClientKeyExchange CreateClient(DhGroup? group = null) => new Client();

    public override ServerKeyExchange CreateServer(DhGroup? group = null) => new Server();

    private static void Combine(ReadOnlySpan<byte> secrets, SshWriter encoded)
    {
        Span<byte> k = stackalloc byte[SHA512.HashSizeInBytes]; // 64 bytes
        SHA512.HashData(secrets, k);
        encoded.WriteString(k);
        CryptographicOperations.ZeroMemory(k);
    }

    private sealed class Client : ClientKeyExchange
    {
        private readonly X25519Share _share = new();
        private readonly Sntrup761DecapsulationKey _kem = Sntrup761DecapsulationKey.Generate();
        private readonly byte[] _public = new byte[Sntrup761.PublicKeySize + X25519.KeySize];

        public Client()
        {
            _kem.EncapsulationKey.Export(_public.AsSpan(0, Sntrup761.PublicKeySize));
            _share.ExportPublicKey(_public.AsSpan(Sntrup761.PublicKeySize));
        }

        public override ReadOnlyMemory<byte> PublicKey => _public;

        public override bool TryComplete(ReadOnlySpan<byte> serverPublicKey, SshWriter encodedSharedSecret)
        {
            if (serverPublicKey.Length != Sntrup761.CiphertextSize + X25519.KeySize)
            {
                return false;
            }

            byte[] secrets = new byte[Sntrup761.SharedSecretSize + X25519.KeySize];
            try
            {
                if (!_kem.TryDecapsulate(serverPublicKey[..Sntrup761.CiphertextSize], secrets.AsSpan(0, Sntrup761.SharedSecretSize))
                    || !_share.TryDerive(serverPublicKey[Sntrup761.CiphertextSize..], secrets.AsSpan(Sntrup761.SharedSecretSize)))
                {
                    return false;
                }

                Combine(secrets, encodedSharedSecret);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secrets);
            }
        }

        public override void Dispose()
        {
            _share.Dispose();
            _kem.Dispose();
        }
    }

    private sealed class Server : ServerKeyExchange
    {
        private readonly X25519Share _share = new();

        public override bool TryRespond(ReadOnlySpan<byte> clientPublicKey, out byte[] serverPublicKey, SshWriter encodedSharedSecret)
        {
            serverPublicKey = [];
            if (clientPublicKey.Length != Sntrup761.PublicKeySize + X25519.KeySize)
            {
                return false;
            }

            byte[] secrets = new byte[Sntrup761.SharedSecretSize + X25519.KeySize];
            byte[] reply = new byte[Sntrup761.CiphertextSize + X25519.KeySize];
            try
            {
                if (!Sntrup761.TryEncapsulate(clientPublicKey[..Sntrup761.PublicKeySize], reply.AsSpan(0, Sntrup761.CiphertextSize), secrets.AsSpan(0, Sntrup761.SharedSecretSize))
                    || !_share.TryDerive(clientPublicKey[Sntrup761.PublicKeySize..], secrets.AsSpan(Sntrup761.SharedSecretSize)))
                {
                    return false;
                }

                _share.ExportPublicKey(reply.AsSpan(Sntrup761.CiphertextSize));
                serverPublicKey = reply;
                Combine(secrets, encodedSharedSecret);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secrets);
            }
        }

        public override void Dispose() => _share.Dispose();
    }
}
#endif

#if ONECRYPTO_FFDH
/// <summary>One finite-field key pair over a group (RFC 4253 §8): e and f are mpints, so is K.</summary>
internal sealed class ModpShare : IDisposable
{
    // RFC 4419 §6.2: an exponent at least twice as long as the longest key derived from the exchange (512 bits here).
    private const int ExponentBits = 1024;

    private readonly FiniteFieldDiffieHellman _key;

    public ModpShare(FiniteFieldDhGroup group)
    {
        _key = FiniteFieldDiffieHellman.Generate(group, Math.Min(ExponentBits, group.MaxPrivateExponentBits));
    }

    public byte[] PublicValue()
    {
        byte[] value = _key.ExportPublicKey();
        return value.AsSpan().TrimStart((byte)0).ToArray();
    }

    public bool TryDerive(ReadOnlySpan<byte> peer, SshWriter encoded)
    {
        byte[] secret = new byte[_key.Group.Size];
        try
        {
            _key.DeriveSharedSecret(peer, secret);
            encoded.WriteMpint(secret);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public void Dispose() => _key.Dispose();
}

internal sealed class ModpClientKeyExchange : ClientKeyExchange
{
    private readonly ModpShare _share;
    private readonly byte[] _public;

    public ModpClientKeyExchange(FiniteFieldDhGroup group)
    {
        _share = new ModpShare(group);
        _public = _share.PublicValue();
    }

    public override ReadOnlyMemory<byte> PublicKey => _public;

    public override bool TryComplete(ReadOnlySpan<byte> serverPublicKey, SshWriter encodedSharedSecret) =>
        _share.TryDerive(serverPublicKey, encodedSharedSecret);

    public override void Dispose() => _share.Dispose();
}

internal sealed class ModpServerKeyExchange(FiniteFieldDhGroup group) : ServerKeyExchange
{
    private readonly ModpShare _share = new(group);

    public override bool TryRespond(ReadOnlySpan<byte> clientPublicKey, out byte[] serverPublicKey, SshWriter encodedSharedSecret)
    {
        serverPublicKey = _share.PublicValue();
        return _share.TryDerive(clientPublicKey, encodedSharedSecret);
    }

    public override void Dispose() => _share.Dispose();
}

/// <summary>The fixed groups of RFC 4253 §8 and RFC 8268.</summary>
internal sealed class ModpMethod(string name, HashAlgorithmName hash, FiniteFieldDhGroup fixedGroup) : KeyExchangeMethod
{
    public override string Name => name;

    public override HashAlgorithmName Hash => hash;

    public override KexWireFormat Format => KexWireFormat.DiffieHellman;

    public override ClientKeyExchange CreateClient(DhGroup? group = null) => new ModpClientKeyExchange(fixedGroup);

    public override ServerKeyExchange CreateServer(DhGroup? group = null) => new ModpServerKeyExchange(fixedGroup);
}

/// <summary>Group exchange (RFC 4419) over a group the server chooses.</summary>
internal sealed class GroupExchangeMethod(string name, HashAlgorithmName hash) : KeyExchangeMethod
{
    public override string Name => name;

    public override HashAlgorithmName Hash => hash;

    public override KexWireFormat Format => KexWireFormat.GroupExchange;

    public override ClientKeyExchange CreateClient(DhGroup? group = null) => new ModpClientKeyExchange(Custom(group));

    public override ServerKeyExchange CreateServer(DhGroup? group = null) => new ModpServerKeyExchange(Custom(group));

    // Throws FiniteFieldDhGroupException, a CryptographicException, for a group that may not be used.
    private static FiniteFieldDhGroup Custom(DhGroup? group)
    {
        ArgumentNullException.ThrowIfNull(group);
        return FiniteFieldDhGroup.FromSafePrime(group.Prime.Span, group.Generator.Span);
    }

    /// <summary>The server's choice (RFC 4419 §3): the smallest RFC 3526 group of at least the preferred size within the
    /// client's bounds, else the largest within them. Groups under 2048 bits are never used (RFC 8270).</summary>
    public static DhGroup? Choose(uint minimum, uint preferred, uint maximum)
    {
        FiniteFieldDhGroup? best = null;
        ReadOnlySpan<int> sizes = [2048, 3072, 4096, 6144, 8192];
        foreach (int bits in sizes)
        {
            if (bits < minimum || bits > maximum)
            {
                continue;
            }

            best = bits switch
            {
                2048 => FiniteFieldDhGroup.Modp2048,
                3072 => FiniteFieldDhGroup.Modp3072,
                4096 => FiniteFieldDhGroup.Modp4096,
                6144 => FiniteFieldDhGroup.Modp6144,
                _ => FiniteFieldDhGroup.Modp8192,
            };
            if (bits >= preferred)
            {
                break;
            }
        }

        return best is null ? null : new DhGroup(best.ExportPrime(), best.ExportGenerator());
    }
}
#endif
