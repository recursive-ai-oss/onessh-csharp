using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Cryptography;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The checks on a host certificate that do not depend on which authority is trusted.</summary>
internal static class HostCertificateCheck
{
    /// <summary>Null when the certificate is good for this host, otherwise what is wrong with it. The caller has already
    /// decided that <see cref="SshCertificate.SignatureKey"/> is trusted for the host.</summary>
    public static string? Problem(SshHostKeyContext context, SshCertificate certificate)
    {
        if (certificate.CertificateType != SshCertificateType.Host)
        {
            return "it is not a host certificate";
        }

        if (!certificate.PublicKey.Blob.Span.SequenceEqual(context.HostKey.Blob.Span))
        {
            return "it certifies another key";
        }

        if (!context.CertificateAuthorityAlgorithms.IsDefault && !IsAllowedAlgorithm(context, certificate))
        {
            return "the authority's signature algorithm is not allowed";
        }

        if (!CertificateSignature.IsValid(certificate,
                allowSha1: !context.CertificateAuthorityAlgorithms.IsDefault && context.CertificateAuthorityAlgorithms.Contains("ssh-rsa")))
        {
            return "the authority's signature does not verify";
        }

        DateTimeOffset now = context.Time ?? DateTimeOffset.UtcNow;
        if (!certificate.IsValidAt(now))
        {
            return now < certificate.ValidAfter ? "it is not yet valid" : "it has expired";
        }

        // No critical option is defined for host certificates, and an unknown one refuses the certificate (PROTOCOL.certkeys).
        if (certificate.CriticalOptions.Count > 0)
        {
            return "it has a critical option that is not understood";
        }

        // A certificate without principals is refused, principals may hold wildcards, and the comparison with the lower-cased
        // host name is case sensitive: all observed against OpenSSH 10.6.
        string host = context.Host.ToLowerInvariant();
        foreach (string principal in certificate.Principals)
        {
            if (KnownHostName.Glob(principal, host, ignoreCase: false))
            {
                return null;
            }
        }

        return "the host name is not one of its principals";
    }

    private static bool IsAllowedAlgorithm(SshHostKeyContext context, SshCertificate certificate)
    {
        try
        {
            var reader = new SshReader(certificate.Signature.Span, "certificate signature");
            return context.CertificateAuthorityAlgorithms.Contains(reader.ReadAscii());
        }
        catch (SshParseException)
        {
            return false;
        }
    }
}
