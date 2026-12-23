using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Protocol.Authentication;

namespace RecursiveAI.OneSsh.Cryptography;

/// <summary>An authority's signature on a certificate.</summary>
internal static class CertificateSignature
{
    /// <summary>True when the signature is good. It does not decide whether the authority is trusted. OneCrypto refuses the SHA-1
    /// <c>ssh-rsa</c> signature, which old authorities still make, so that one is checked here, and only where the caller's
    /// authority algorithms name it.</summary>
    public static bool IsValid(SshCertificate certificate, bool allowSha1) =>
        certificate.VerifySignature() == SshSignatureStatus.Valid
        || (allowSha1 && SshSignatures.Verify(certificate.SignatureKey, "ssh-rsa", certificate.SignedData.Span, certificate.Signature.Span));
}
