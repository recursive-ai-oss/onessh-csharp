using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Authentication;

/// <summary>SSH signature algorithms: their names, the blobs they produce (RFC 4253 §6.6, RFC 5656 §3.1.2, RFC 8332, RFC 8709,
/// <c>PROTOCOL.u2f</c>) and the data user authentication signs.</summary>
internal static class SshSignatures
{
    private const string CertificateSuffix = "-cert-v01@openssh.com";
    private const string OpenSshSuffix = "@openssh.com";

    // sshd_config(5) RequiredRSASize defaults to 1024; the upper bound keeps verification cost bounded before authentication.
    private const int MinimumRsaBits = 1024;
    private const int MaximumRsaBits = 16384;

    /// <summary>The user presence flag of a security key signature (<c>PROTOCOL.u2f</c>).</summary>
    public const byte UserPresent = 0x01;

    public static bool IsCertificateAlgorithm(string algorithm) => algorithm.EndsWith(CertificateSuffix, StringComparison.Ordinal);

    /// <summary>The name written in the signature blob for an algorithm name used in a request.</summary>
    public static string BaseAlgorithm(string algorithm)
    {
        if (!IsCertificateAlgorithm(algorithm))
        {
            return algorithm;
        }

        string name = algorithm[..^CertificateSuffix.Length];
        return name.StartsWith("sk-", StringComparison.Ordinal) || name.StartsWith("webauthn-", StringComparison.Ordinal) ? name + OpenSshSuffix : name;
    }

    public static string CertificateAlgorithm(string baseAlgorithm) =>
        (baseAlgorithm.EndsWith(OpenSshSuffix, StringComparison.Ordinal) ? baseAlgorithm[..^OpenSshSuffix.Length] : baseAlgorithm) + CertificateSuffix;

    /// <summary>True when a key of this type can make signatures of the algorithm.</summary>
    public static bool Fits(SshPublicKey key, string baseAlgorithm) => key.Type == SshKeyType.Rsa
        ? baseAlgorithm is "rsa-sha2-512" or "rsa-sha2-256" or "ssh-rsa"
        : baseAlgorithm == key.TypeName;

    /// <summary>As the other overload, but a security key signature passes without its user having been present, and
    /// <paramref name="securityKeyFlags"/> is what it signed (null for other keys). For a caller that decides about presence.</summary>
    public static bool Verify(SshPublicKey key, string baseAlgorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signatureBlob, out byte? securityKeyFlags)
    {
        securityKeyFlags = null;
        if (!Fits(key, baseAlgorithm))
        {
            return false;
        }

        try
        {
            var reader = new SshReader(signatureBlob, "SSH signature");
            if (reader.ReadAscii() != baseAlgorithm)
            {
                return false;
            }

            ReadOnlySpan<byte> signature = reader.ReadString();
            if (key.Type is SshKeyType.SkEd25519 or SshKeyType.SkEcdsaP256)
            {
                return VerifySecurityKey(key, data, signature, ref reader, out securityKeyFlags);
            }

            reader.ThrowIfNotEmpty();
            return key.Type switch
            {
                SshKeyType.Ed25519 => signature.Length == 64 && Ed25519.Verify(key.Ed25519Key.Span, data, signature),
                SshKeyType.Rsa => VerifyRsa(key, baseAlgorithm, data, signature),
                SshKeyType.EcdsaP256 => VerifyEcdsa(key, HashAlgorithmName.SHA256, 32, data, signature),
                SshKeyType.EcdsaP384 => VerifyEcdsa(key, HashAlgorithmName.SHA384, 48, data, signature),
                SshKeyType.EcdsaP521 => VerifyEcdsa(key, HashAlgorithmName.SHA512, 66, data, signature),
                _ => false,
            };
        }
        catch (Exception e) when (e is FormatException or ArgumentException or CryptographicException or NotSupportedException or OverflowException)
        {
            return false;
        }
    }

    /// <summary>Checks a signature blob. False for anything that is not a valid signature of exactly this algorithm by this key;
    /// nothing from hostile input throws.</summary>
    public static bool Verify(SshPublicKey key, string baseAlgorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signatureBlob) =>
        // User presence is required, as sshd does unless a key is marked no-touch-required.
        Verify(key, baseAlgorithm, data, signatureBlob, out byte? flags) && (flags is null || (flags & UserPresent) != 0);

    /// <summary>Signs with a key that can hand out plain signatures (in memory, a file, an agent, a token). Security keys also
    /// report flags and a counter, which a signing key cannot, so they are refused here.</summary>
    public static async ValueTask<byte[]> SignAsync(ISigningKey key, string algorithm, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(algorithm);
        string name = BaseAlgorithm(algorithm);
        SignatureSpec spec = name switch
        {
            "ssh-ed25519" => SignatureSpec.Ed25519(),
            "rsa-sha2-256" => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256),
            "rsa-sha2-512" => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512),
            "ssh-rsa" => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA1),
            "ecdsa-sha2-nistp256" => SignatureSpec.Ecdsa(HashAlgorithmName.SHA256, EcdsaSignatureFormat.Rfc4754),
            "ecdsa-sha2-nistp384" => SignatureSpec.Ecdsa(HashAlgorithmName.SHA384, EcdsaSignatureFormat.Rfc4754),
            "ecdsa-sha2-nistp521" => SignatureSpec.Ecdsa(HashAlgorithmName.SHA512, EcdsaSignatureFormat.Rfc4754),
            _ => throw new NotSupportedException($"Signing with {algorithm} is not supported."),
        };

        byte[] raw = await key.SignAsync(data, spec, cancellationToken).ConfigureAwait(false);
        using var writer = new SshWriter();
        writer.WriteString(name);
        if (spec.Kind == SignatureKind.Ecdsa)
        {
            using var inner = new SshWriter();
            inner.WriteMpint(raw.AsSpan(0, raw.Length / 2));
            inner.WriteMpint(raw.AsSpan(raw.Length / 2));
            writer.WriteString(inner.Written);
        }
        else
        {
            writer.WriteString(raw);
        }

        return writer.ToArray();
    }

    /// <summary>RFC 4252 §7: the session identifier followed by the request as sent, with the flag true and no signature.
    /// The host-bound method adds the server host key (<c>PROTOCOL</c>, "Host-bound public key authentication").</summary>
    public static byte[] PublicKeySignedData(ReadOnlySpan<byte> sessionId, string userName, string serviceName, PublicKeyAuthMethod method)
    {
        using var writer = new SshWriter();
        WriteRequestStart(writer, sessionId, userName, serviceName, method.MethodName);
        writer.WriteByte(1);
        writer.WriteString(method.Algorithm);
        writer.WriteString(method.PublicKey.Span);
        if (method.ServerHostKey is { } hostKey)
        {
            writer.WriteString(hostKey.Span);
        }

        return writer.ToArray();
    }

    /// <summary>RFC 4252 §9.</summary>
    public static byte[] HostBasedSignedData(ReadOnlySpan<byte> sessionId, string userName, string serviceName, string algorithm, ReadOnlySpan<byte> hostKey, string clientHostName, string clientUserName)
    {
        using var writer = new SshWriter();
        WriteRequestStart(writer, sessionId, userName, serviceName, "hostbased");
        writer.WriteString(algorithm);
        writer.WriteString(hostKey);
        writer.WriteUtf8(clientHostName);
        writer.WriteUtf8(clientUserName);
        return writer.ToArray();
    }

    private static void WriteRequestStart(SshWriter writer, ReadOnlySpan<byte> sessionId, string userName, string serviceName, string method)
    {
        writer.WriteString(sessionId);
        writer.WriteNumber(SshMessageNumber.UserAuthRequest);
        writer.WriteUtf8(userName);
        writer.WriteString(serviceName);
        writer.WriteString(method);
    }

    private static bool VerifyRsa(SshPublicKey key, string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        int length = key.RsaModulus.Span.TrimStart((byte)0).Length;
        if (key.KeySizeBits is < MinimumRsaBits or > MaximumRsaBits || signature.IsEmpty || signature.Length > length)
        {
            return false;
        }

        // Some senders drop leading zero bytes of the integer; RFC 8017 verification wants the modulus length.
        var padded = new byte[length];
        signature.CopyTo(padded.AsSpan(length - signature.Length));
        HashAlgorithmName hash = algorithm switch
        {
            "rsa-sha2-256" => HashAlgorithmName.SHA256,
            "rsa-sha2-512" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA1,
        };
        return SignatureSpec.RsaPkcs1(hash).Verify(key.ToPublicKeyInfo(), data, padded).Status == SignatureStatus.Valid;
    }

    private static bool VerifyEcdsa(SshPublicKey key, HashAlgorithmName hash, int size, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        var reader = new SshReader(signature, "SSH ECDSA signature");
        ReadOnlySpan<byte> r = reader.ReadMpint();
        ReadOnlySpan<byte> s = reader.ReadMpint();
        reader.ThrowIfNotEmpty();
        r = r.TrimStart((byte)0);
        s = s.TrimStart((byte)0);
        if (r.Length > size || s.Length > size)
        {
            return false;
        }

        var fixedForm = new byte[2 * size];
        r.CopyTo(fixedForm.AsSpan(size - r.Length));
        s.CopyTo(fixedForm.AsSpan((2 * size) - s.Length));
        return SignatureSpec.Ecdsa(hash, EcdsaSignatureFormat.Rfc4754).Verify(key.ToPublicKeyInfo(), data, fixedForm).Status == SignatureStatus.Valid;
    }

    // PROTOCOL.u2f "SSH U2F Signatures": the authenticator signs SHA256(application) || flags || counter || SHA256(message).
    private static bool VerifySecurityKey(SshPublicKey key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ref SshReader reader, out byte? securityKeyFlags)
    {
        securityKeyFlags = null;
        byte flags = reader.ReadByte();
        uint counter = reader.ReadUInt32();
        reader.ThrowIfNotEmpty();

        if (key.Application is null)
        {
            return false;
        }

        securityKeyFlags = flags;

        var signed = new byte[32 + 1 + 4 + 32];
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key.Application), signed.AsSpan(0, 32));
        signed[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(signed.AsSpan(33), counter);
        SHA256.HashData(data, signed.AsSpan(37));

        if (key.Type == SshKeyType.SkEd25519)
        {
            return signature.Length == 64 && Ed25519.Verify(key.Ed25519Key.Span, signed, signature);
        }

        using var writer = new SshWriter();
        writer.WriteString("ecdsa-sha2-nistp256");
        writer.WriteString("nistp256");
        writer.WriteString(key.EcPoint.Span);
        return VerifyEcdsa(SshPublicKey.Parse(writer.Written), HashAlgorithmName.SHA256, 32, signed, signature);
    }
}
