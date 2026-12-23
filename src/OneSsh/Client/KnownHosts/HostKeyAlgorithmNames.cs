using System.Linq;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Which negotiation names a key type can answer.</summary>
internal static class HostKeyAlgorithmNames
{
    private const string Suffix = "-cert-v01@openssh.com";

    private static readonly string[] Plain =
    [
        "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa",
    ];

    /// <summary>The types of host key, each once.</summary>
    public static IReadOnlyList<string> KeyTypes { get; } =
    [
        "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-dss",
    ];

    /// <summary>Every certificate algorithm: an authority's key type says nothing about the host's.</summary>
    public static IReadOnlyList<string> Certificates { get; } = [.. Plain.Select(Certificate)];

    /// <summary>The plain and certificate names for a key of this type; none for a type this library cannot use.</summary>
    public static IReadOnlyList<string> ForKeyType(string keyType)
    {
        // No ssh-dss certificates: the algorithm lists have none.
        if (keyType == "ssh-dss")
        {
            return [keyType];
        }

        string[] names = keyType switch
        {
            "ssh-rsa" => ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
            "sk-ecdsa-sha2-nistp256@openssh.com" => [keyType, "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"],
            _ => Plain.Contains(keyType) ? [keyType] : [],
        };
        return [.. names.Select(Certificate), .. names];
    }

    private static string Certificate(string name) =>
        (name.EndsWith("@openssh.com", StringComparison.Ordinal) ? name[..name.IndexOf('@', StringComparison.Ordinal)] : name) + Suffix;
}
