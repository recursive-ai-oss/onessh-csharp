using System.Collections.Immutable;
using System.Linq;
using System.Net;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Cryptography;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Checks a user certificate against a trusted authority (OpenSSH <c>PROTOCOL.certkeys</c>).</summary>
internal static class UserCertificate
{
    /// <summary>Null when the certificate is refused; otherwise the narrowing its options and extensions ask for.</summary>
    /// <param name="certificate">The certificate offered.</param>
    /// <param name="authority">The trusted authority that must have signed it.</param>
    /// <param name="acceptedPrincipals">Names of which the certificate must list at least one.</param>
    /// <param name="address">The client's address, for <c>source-address</c>.</param>
    /// <param name="now">The wall clock.</param>
    public static SshSessionPolicy? Check(
        SshCertificate certificate,
        SshPublicKey authority,
        IReadOnlyList<string> acceptedPrincipals,
        IPAddress? address,
        DateTimeOffset now)
    {
        // A certificate that lists no principals is good for nobody (observed against OpenSSH 10.6, and sshd_config(5)).
        if (!certificate.SignatureKey.Equals(authority)
            || certificate.CertificateType != SshCertificateType.User
            || !certificate.IsValidAt(now)
            || !certificate.Principals.Any(name => acceptedPrincipals.Contains(name, StringComparer.Ordinal))
            // The engine let the certificate through only with an authority algorithm the settings name.
            || !CertificateSignature.IsValid(certificate, allowSha1: true))
        {
            return null;
        }

        string? command = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (SshCertificateOption option in certificate.CriticalOptions)
        {
            // An unknown or repeated critical option refuses the certificate.
            if (!seen.Add(option.Name))
            {
                return null;
            }

            switch (option.Name)
            {
                case "force-command":
                    command = Text(option);
                    if (command is null)
                    {
                        return null;
                    }

                    break;
                case "source-address":
                    if (Text(option) is not { } list || SshPatterns.AddressList.TryParse(list, cidrOnly: true)?.Matches(address) != true)
                    {
                        return null;
                    }

                    break;
                // Only a security key can verify its user; the caller holds the signature's flags and enforces this.
                case "verify-required":
                    break;
                default:
                    return null;
            }
        }

        bool forwarding = Has(certificate, "permit-port-forwarding");
        ImmutableArray<SshForwardRule> rules = forwarding ? [new SshForwardRule("*", null)] : [];
        ImmutableArray<string> paths = forwarding ? ["*"] : [];
        return SshSessionPolicy.Unrestricted with
        {
            ForcedCommand = command,
            AllowPty = Has(certificate, "permit-pty"),
            AllowAgentForwarding = Has(certificate, "permit-agent-forwarding"),
            AllowX11Forwarding = Has(certificate, "permit-X11-forwarding"),
            LocalForwarding = rules,
            RemoteForwarding = rules,
            LocalStreamForwarding = paths,
            RemoteStreamForwarding = paths,
        };
    }

    public static bool RequiresVerification(SshCertificate certificate) =>
        certificate.CriticalOptions.Any(option => string.Equals(option.Name, "verify-required", StringComparison.Ordinal));

    public static bool AllowsNoTouch(SshCertificate certificate) => Has(certificate, "no-touch-required");

    public static bool IsSecurityKey(SshPublicKey key) => key.Type is SshKeyType.SkEd25519 or SshKeyType.SkEcdsaP256;

    private static bool Has(SshCertificate certificate, string extension) =>
        certificate.Extensions.Any(item => string.Equals(item.Name, extension, StringComparison.Ordinal));

    // The option's data is itself a string holding the value.
    private static string? Text(SshCertificateOption option)
    {
        try
        {
            var reader = new SshReader(option.Data.Span, "certificate option");
            string value = StrictText.Decode(reader.ReadString());
            reader.ThrowIfNotEmpty();
            return value;
        }
        catch (Exception e) when (e is SshParseException or ArgumentException)
        {
            return null;
        }
    }
}

/// <summary>UTF-8 that refuses rather than replaces.</summary>
internal static class StrictText
{
    private static readonly System.Text.UTF8Encoding Utf8 = new(false, true);

    public static string Decode(ReadOnlySpan<byte> bytes) => Utf8.GetString(bytes);

    public static byte[] Encode(string text) => Utf8.GetBytes(text);
}
