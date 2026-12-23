using System.Buffers;
using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol.Connection;

/// <summary>How a policy's grants match what a peer names. Names are compared as they arrived: nothing is resolved or normalised,
/// so a rule for <c>localhost</c> does not cover <c>127.0.0.1</c>.</summary>
internal static class PolicyRules
{
    private static readonly SearchValues<char> AddressPatternCharacters = SearchValues.Create("0123456789.*?");
    private static readonly SearchValues<char> AddressCharacters = SearchValues.Create("0123456789.");

    public static bool AllowsHost(ImmutableArray<SshForwardRule> rules, string host, uint port)
    {
        // A NUL or control character could make the resolver see a shorter name than the one matched here.
        foreach (char c in host)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                return false;
            }
        }

        foreach (SshForwardRule rule in rules)
        {
            if (rule.Port is int allowed && allowed != port)
            {
                continue;
            }

            // "10.0.0.*" is meant as addresses; it must not admit the name "10.0.0.evil.example".
            string pattern = rule.HostPattern;
            if (IsAddressPattern(pattern) && host.AsSpan().ContainsAnyExcept(AddressCharacters))
            {
                continue;
            }

            if (Matches(pattern, host, ignoreCase: true))
            {
                return true;
            }
        }

        return false;
    }

    // A rule of digits, dots and wildcards: it names addresses only.
    private static bool IsAddressPattern(string pattern) =>
        !pattern.AsSpan().ContainsAnyExcept(AddressPatternCharacters) && pattern.AsSpan().ContainsAnyInRange('0', '9');

    /// <summary>The host pattern that allows only what both allow, or null when neither is within the other. A pattern that could
    /// match names is not within an address rule, however alike they look.</summary>
    public static string? NarrowerHost(string first, string second) =>
        SshPatterns.Narrower(first, second) is { } narrower
        && !((IsAddressPattern(first) || IsAddressPattern(second)) && narrower.AsSpan().ContainsAnyExcept(AddressPatternCharacters))
            ? narrower
            : null;

    /// <summary>The path patterns both lists allow, by the rules of <see cref="AllowsPath"/>: for each pair the one within the
    /// other.</summary>
    public static IEnumerable<string> IntersectPaths(ImmutableArray<string> first, ImmutableArray<string> second) =>
        (from a in first
         from b in second
         let narrower = WithinPath(a, b) ? b : WithinPath(b, a) ? a : null
         where narrower is not null
         select narrower).Distinct(StringComparer.Ordinal);

    // The pattern "*" alone is every path; in any other, a wildcard stays within its segment.
    private static bool WithinPath(string wide, string narrow)
    {
        if (wide == "*")
        {
            return true;
        }

        string[] wider = wide.Split('/');
        string[] narrower = narrow.Split('/');
        return narrow != "*" && wider.Length == narrower.Length && wider.Zip(narrower).All(pair => SshPatterns.Covers(pair.First, pair.Second));
    }

    /// <summary>Unix socket paths. <c>*</c> and <c>?</c> stay within one path segment, except in the pattern <c>*</c>, which grants
    /// every path. A path with a <c>..</c> segment is never granted.</summary>
    public static bool AllowsPath(ImmutableArray<string> patterns, string path)
    {
        if (path.Length == 0 || path.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        string[] segments = path.Split('/');
        if (Array.IndexOf(segments, "..") >= 0)
        {
            return false;
        }

        foreach (string pattern in patterns)
        {
            if (pattern == "*")
            {
                return true;
            }

            string[] wanted = pattern.Split('/');
            if (wanted.Length != segments.Length)
            {
                continue;
            }

            int i = 0;
            while (i < wanted.Length && Matches(wanted[i], segments[i], ignoreCase: false))
            {
                i++;
            }

            if (i == wanted.Length)
            {
                return true;
            }
        }

        return false;
    }

    public static bool AllowsName(ImmutableArray<string> patterns, string name)
    {
        foreach (string pattern in patterns)
        {
            if (Matches(pattern, name, ignoreCase: false))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary><c>*</c> matches any run of characters and <c>?</c> one.</summary>
    public static bool Matches(ReadOnlySpan<char> pattern, ReadOnlySpan<char> text, bool ignoreCase)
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
            else if (p < pattern.Length && (pattern[p] == '?' || Same(pattern[p], text[t], ignoreCase)))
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

    private static bool Same(char a, char b, bool ignoreCase) =>
        a == b || (ignoreCase && char.ToUpperInvariant(a) == char.ToUpperInvariant(b));
}
