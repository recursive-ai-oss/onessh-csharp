using System.Globalization;
using System.IO.Enumeration;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>ssh_config(5) PATTERNS: <c>*</c> and <c>?</c>, comma-separated lists, <c>!</c> negation, and CIDR lists.</summary>
internal static class ConfigPatterns
{
    public static bool Match(ReadOnlySpan<char> text, ReadOnlySpan<char> pattern)
    {
        // Greedy matching with one restart point, so a hostile pattern cannot take exponential time.
        int t = 0, p = 0, star = -1, resume = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                resume = t;
            }
            else if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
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

    /// <summary>True when some pattern matches and no negated pattern does.</summary>
    public static bool MatchList(string text, IEnumerable<string> patterns)
    {
        bool matched = false;
        foreach (string pattern in patterns)
        {
            bool negated = pattern.StartsWith('!');
            if (Match(text, pattern.AsSpan(negated ? 1 : 0)))
            {
                if (negated)
                {
                    return false;
                }

                matched = true;
            }
        }

        return matched;
    }

    public static bool MatchList(string text, string commaSeparated) => MatchList(text, commaSeparated.Split(','));

    /// <summary>Parses <c>address[/length]</c> entries. The bits of the address below the length must be zero.</summary>
    /// <exception cref="FormatException">An entry is not a network.</exception>
    public static List<IPNetwork> Networks(string list) => [.. list.Split(',').Select(Network)];

    private static IPNetwork Network(string entry)
    {
        int slash = entry.IndexOf('/', StringComparison.Ordinal);
        string text = slash < 0 ? entry : entry[..slash];
        if (!IPAddress.TryParse(text, out IPAddress? address))
        {
            throw new FormatException($"\"{entry}\" is not a network");
        }

        int bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        int length = bits;
        if (slash >= 0 && (!int.TryParse(entry.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out length) || length > bits))
        {
            throw new FormatException($"\"{entry}\" has a bad prefix length");
        }

        byte[] bytes = address.GetAddressBytes();
        for (int bit = length; bit < bits; bit++)
        {
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0)
            {
                throw new FormatException($"\"{entry}\" has address bits below its prefix length");
            }
        }

        return new IPNetwork(address, length);
    }

    /// <summary>glob(7) over one path segment: <c>*</c>, <c>?</c> and <c>[...]</c>. A leading dot is matched only by a
    /// dot.</summary>
    public static bool Glob(string name, string pattern) =>
        (!name.StartsWith('.') || pattern.StartsWith('.')) && GlobFrom(name, pattern);

    private static bool GlobFrom(ReadOnlySpan<char> name, ReadOnlySpan<char> pattern)
    {
        if (!pattern.Contains('['))
        {
            return FileSystemName.MatchesSimpleExpression(pattern, name, ignoreCase: false);
        }

        int n = 0, p = 0, star = -1, resume = 0;
        while (n < name.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                resume = n;
                continue;
            }

            if (p < pattern.Length && One(name[n], pattern, ref p))
            {
                n++;
                continue;
            }

            if (star < 0)
            {
                return false;
            }

            p = star + 1;
            n = ++resume;
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }

    // Matches one character against the pattern at p, and moves p past what it used when it matches.
    private static bool One(char c, ReadOnlySpan<char> pattern, ref int p)
    {
        int close = pattern[p] == '[' && p + 2 <= pattern.Length ? pattern[(p + 2)..].IndexOf(']') : -1;
        if (close < 0)
        {
            if (pattern[p] != '?' && pattern[p] != c)
            {
                return false;
            }

            p++;
            return true;
        }

        ReadOnlySpan<char> set = pattern.Slice(p + 1, close + 1);
        bool negated = set[0] is '!' or '^';
        bool found = false;
        for (int i = negated ? 1 : 0; i < set.Length; i++)
        {
            if (i + 2 < set.Length && set[i + 1] == '-')
            {
                found |= c >= set[i] && c <= set[i + 2];
                i += 2;
            }
            else
            {
                found |= c == set[i];
            }
        }

        if (found == negated)
        {
            return false;
        }

        p += close + 3;
        return true;
    }
}
