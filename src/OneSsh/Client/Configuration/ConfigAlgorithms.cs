using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneSsh.Algorithms;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>The algorithm list syntax: a list that replaces the set, or <c>+</c> (append), <c>-</c> (remove, with patterns) or
/// <c>^</c> (move to the front).</summary>
internal static class ConfigAlgorithms
{
    private const string Cert = "-cert-v01@openssh.com";

    // Signature algorithm lists take patterns everywhere. A pattern expands in this order, which is that of "ssh -Q key-sig".
    private static readonly ImmutableArray<string> Signatures =
    [
        "ssh-ed25519", "ssh-ed25519" + Cert, "sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519" + Cert,
        "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert",
        "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256" + Cert, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384" + Cert,
        "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521" + Cert, "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256" + Cert,
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256" + Cert,
        "ssh-rsa", "ssh-rsa" + Cert, "rsa-sha2-256", "rsa-sha2-256" + Cert, "rsa-sha2-512", "rsa-sha2-512" + Cert,
        "ssh-dss",
    ];

    private static readonly ImmutableArray<SshAlgorithmPreferences> Sets =
        [SshAlgorithms.Legacy(SshRole.Client), SshAlgorithms.Fips(SshRole.Client)];

    public static bool IsAlgorithmKeyword(string keyword) => keyword is "ciphers" or "macs" or "kexalgorithms" or "hostkeyalgorithms"
        or "pubkeyacceptedalgorithms" or "casignaturealgorithms" or "hostbasedacceptedalgorithms";

    private static bool IsSignature(string keyword) => keyword is not ("ciphers" or "macs" or "kexalgorithms");

    private static IEnumerable<string> Known(string keyword) => keyword switch
    {
        "ciphers" => Sets.SelectMany(s => s.Ciphers),
        "macs" => Sets.SelectMany(s => s.Macs),
        "kexalgorithms" => Sets.SelectMany(s => s.KeyExchange),
        _ => Signatures,
    };

    private static (char Operator, List<string> Names) Parse(string keyword, string value)
    {
        char op = value.Length > 0 && value[0] is '+' or '-' or '^' ? value[0] : '\0';
        List<string> names = [.. value[(op == '\0' ? 0 : 1)..].Split(',')];
        if (names.Count > 1 && names[^1].Length == 0)
        {
            names.RemoveAt(names.Count - 1);
        }

        if (names.Any(static n => n.Length == 0))
        {
            throw new FormatException($"\"{value}\" has an empty name");
        }

        return (op, names);
    }

    /// <summary>Refuses names that nothing knows, so a typing mistake is not silently dropped.</summary>
    public static void Check(string keyword, string value)
    {
        (char op, List<string> names) = Parse(keyword, value);
        if (op == '-')
        {
            return;
        }

        bool signature = IsSignature(keyword);
        foreach (string name in names)
        {
            bool pattern = signature && (name.StartsWith('!') || name.AsSpan().IndexOfAny('*', '?') >= 0);
            if (!pattern && !Known(keyword).Contains(name))
            {
                throw new FormatException($"\"{name}\" is not an algorithm of this kind");
            }
        }
    }

    /// <summary>Applies a checked value to a set. Names that cannot be offered are left out and added to
    /// <paramref name="unsupported"/>.</summary>
    /// <exception cref="FormatException">Nothing is left to offer.</exception>
    public static ImmutableArray<string> Apply(string keyword, string value, ImmutableArray<string> defaults, List<string> unsupported)
    {
        (char op, List<string> names) = Parse(keyword, value);
        List<string> result;
        if (op == '-')
        {
            result = [.. defaults.Where(d => !ConfigPatterns.MatchList(d, names))];
        }
        else
        {
            List<string> named = names;
            if (IsSignature(keyword) && names.Any(static n => n.StartsWith('!') || n.AsSpan().IndexOfAny('*', '?') >= 0))
            {
                // An authority signs with a plain algorithm, so patterns do not bring in certificate names there.
                named = [.. Signatures.Where(s => ConfigPatterns.MatchList(s, names)
                    && (keyword != "casignaturealgorithms" || !s.Contains("-cert", StringComparison.Ordinal)))];
            }

            result = op switch
            {
                '+' => [.. defaults, .. named],
                '^' => [.. named, .. defaults],
                _ => named,
            };
            unsupported.AddRange(named.Where(n => !SshAlgorithms.IsAvailable(n)).Distinct());
        }

        // Names this library has no code for are never offered. Names that only this build lacks stay, for builds that have them.
        ImmutableArray<string> known = [.. result.Distinct().Where(n => Sets.Any(s => Lists(s, keyword).Contains(n)))];
        return known.Any(SshAlgorithms.IsAvailable)
            ? known
            : throw new FormatException(unsupported.Count > 0
                ? $"nothing is left to offer: this build does not have {string.Join(", ", unsupported)}"
                : $"nothing is left to offer after \"{value}\"");
    }

    private static ImmutableArray<string> Lists(SshAlgorithmPreferences set, string keyword) => keyword switch
    {
        "ciphers" => set.Ciphers,
        "macs" => set.Macs,
        "kexalgorithms" => set.KeyExchange,
        _ => set.HostKey,
    };
}
