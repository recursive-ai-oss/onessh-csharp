using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Server;

/// <summary>The wildcard and address patterns of ssh_config(5) PATTERNS, as the server's options use them.</summary>
internal static class SshPatterns
{
    /// <summary>True when <paramref name="text"/> matches <paramref name="pattern"/>: <c>*</c> is any run, <c>?</c> one character.</summary>
    public static bool Matches(string pattern, string text, StringComparison comparison = StringComparison.Ordinal) =>
        Match(pattern, text, comparison, literalWildcards: false);

    /// <summary>True when every string <paramref name="narrow"/> matches is also matched by <paramref name="wide"/>. It never answers
    /// true wrongly; some true containments between two wildcard patterns are answered false.</summary>
    public static bool Covers(string wide, string narrow) => Match(wide, narrow, StringComparison.Ordinal, literalWildcards: true);

    /// <summary>The patterns both lists allow: for each pair the narrower one, when one covers the other.</summary>
    public static IEnumerable<string> Intersect(IReadOnlyList<string> first, IReadOnlyList<string> second)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string a in first)
        {
            foreach (string b in second)
            {
                string? narrower = Narrower(a, b);
                if (narrower is not null && seen.Add(narrower))
                {
                    yield return narrower;
                }
            }
        }
    }

    public static string? Narrower(string a, string b) => Covers(a, b) ? b : Covers(b, a) ? a : null;

    // With literalWildcards the text is itself a pattern: its '*' can only be taken by a '*', and its '?' by '*' or '?'.
    private static bool Match(string pattern, string text, StringComparison comparison, bool literalWildcards)
    {
        int p = 0;
        int t = 0;
        int star = -1;
        int resume = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                resume = t;
            }
            else if (p < pattern.Length && Same(pattern[p], text[t], comparison, literalWildcards))
            {
                p++;
                t++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                t = ++resume;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }

    private static bool Same(char pattern, char text, StringComparison comparison, bool literalWildcards)
    {
        if (literalWildcards && text == '*')
        {
            return false;
        }

        return pattern == '?' || pattern == text
            || (comparison == StringComparison.OrdinalIgnoreCase && char.ToUpperInvariant(pattern) == char.ToUpperInvariant(text));
    }

    /// <summary>A list of address patterns and CIDR blocks, as in <c>from=</c> and a certificate's <c>source-address</c>.</summary>
    internal sealed class AddressList
    {
        private readonly List<Entry> _entries = [];

        private readonly record struct Entry(bool Negated, string Pattern, IPNetwork? Network);

        /// <summary>Null when the list is malformed: white space, a bad CIDR block, one with host bits set, or (when
        /// <paramref name="cidrOnly"/>) anything that is not an address or block.</summary>
        public static AddressList? TryParse(string list, bool cidrOnly = false)
        {
            var result = new AddressList();
            foreach (string item in list.Split(','))
            {
                // "a, !b" would leave an exclusion that matches nothing and so lets b in. Refuse the list instead of guessing.
                if (item.Any(char.IsWhiteSpace))
                {
                    return null;
                }

                bool negated = !cidrOnly && item.StartsWith('!');
                string pattern = negated ? item[1..] : item;
                IPNetwork? network = null;
                if (pattern.Contains('/', StringComparison.Ordinal))
                {
                    if (!IPNetwork.TryParse(pattern, out IPNetwork parsed) || !HostBitsClear(pattern, parsed))
                    {
                        return null;
                    }

                    network = parsed;
                }
                else if (cidrOnly)
                {
                    if (!IPAddress.TryParse(pattern, out IPAddress? single))
                    {
                        return null;
                    }

                    network = new IPNetwork(single, single.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
                }

                result._entries.Add(new Entry(negated, pattern, network));
            }

            return result;
        }

        /// <summary>True when a pattern matches and no negated one does. Host names are never looked up, so only addresses match
        /// (as <c>UseDNS no</c>, the sshd default).</summary>
        public bool Matches(IPAddress? address)
        {
            if (address is null)
            {
                return false;
            }

            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }
            else if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
            {
                address = new IPAddress(address.GetAddressBytes());
            }

            string text = address.ToString();
            bool matched = false;
            foreach (Entry entry in _entries)
            {
                bool hit = entry.Network is { } network
                    ? network.BaseAddress.AddressFamily == address.AddressFamily && network.Contains(address)
                    : SshPatterns.Matches(entry.Pattern, text, StringComparison.OrdinalIgnoreCase);
                if (hit)
                {
                    if (entry.Negated)
                    {
                        return false;
                    }

                    matched = true;
                }
            }

            return matched;
        }

        // IPNetwork.TryParse accepts or masks host bits depending on the runtime; a block that names them is refused here.
        private static bool HostBitsClear(string pattern, IPNetwork network) =>
            IPAddress.TryParse(pattern.AsSpan(0, pattern.IndexOf('/', StringComparison.Ordinal)), out IPAddress? address)
            && address.Equals(network.BaseAddress);
    }
}
