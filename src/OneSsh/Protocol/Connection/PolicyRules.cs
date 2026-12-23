using System.Buffers;
using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol.Connection;

/// <summary>How a policy's grants match what a peer names. A rule grants what will be connected to or listened on: an address,
/// however it is spelled, is matched by address rules and <c>*</c> alone, and a name by name rules and <c>*</c>. Names are compared as
/// they arrived and nothing is resolved, so a rule for <c>localhost</c> does not cover <c>127.0.0.1</c>.</summary>
internal static class PolicyRules
{
    private static readonly SearchValues<char> AddressPatternCharacters = SearchValues.Create("0123456789.*?");

    // Occur in IPv6 literals and their zones and in no host name.
    private static readonly SearchValues<char> NotInNames = SearchValues.Create(":%[]");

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
            if ((rule.Port is null || rule.Port == port) && MatchesHost(rule.HostPattern, host))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesHost(string pattern, string host)
    {
        if (IsEverything(pattern))
        {
            return true;
        }

        // The resolver's own reading of an address: short, octal and hexadecimal IPv4, brackets, zones and IPv4-mapped IPv6 too.
        if (IPAddress.TryParse(host, out IPAddress? address))
        {
            return IsAddressRule(pattern) && MatchesAddress(pattern, host, address);
        }

        // What is neither an address nor can be a name (a stray zone, an address with a trailing dot) is granted by "*" only.
        if (IsAddressRule(pattern) || host.AsSpan().ContainsAny(NotInNames) || IPAddress.TryParse(host.AsSpan().TrimEnd('.'), out _))
        {
            return false;
        }

        // Some resolvers fold look-alike characters into ASCII, so a wildcard takes ASCII names only.
        return (Ascii.IsValid(host) || !pattern.AsSpan().ContainsAny('*', '?')) && Matches(pattern, host, ignoreCase: true);
    }

    private static bool IsEverything(string pattern) => pattern.Length > 0 && !pattern.AsSpan().ContainsAnyExcept('*');

    private static bool MatchesAddress(string pattern, string host, IPAddress address)
    {
        if (pattern.Equals(host, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // An IPv4-mapped address is connected to over IPv4, so either form of rule covers it. A zone only picks the interface.
        byte[] bytes = address.GetAddressBytes();
        IPAddress plain = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : new IPAddress(bytes);
        if (IPAddress.TryParse(pattern, out IPAddress? named))
        {
            // Only a rule written in the usual form covers other spellings: "127.1", or one with a zone, covers what is written
            // the same way.
            return !pattern.Contains('%', StringComparison.Ordinal) && pattern.Equals(named.ToString(), StringComparison.OrdinalIgnoreCase)
                && (named.IsIPv4MappedToIPv6 ? named.MapToIPv4() : named).Equals(plain);
        }

        return pattern.Contains(':', StringComparison.Ordinal)
            ? address.AddressFamily == AddressFamily.InterNetworkV6 && Matches(pattern, new IPAddress(bytes).ToString(), ignoreCase: true)
            : plain.AddressFamily == AddressFamily.InterNetwork && Matches(pattern, plain.ToString(), ignoreCase: false);
    }

    // An address, or digits, dots and wildcards with at least one digit, or anything with a colon: it names addresses only.
    private static bool IsAddressRule(string pattern) =>
        IsNumericPattern(pattern) || pattern.Contains(':', StringComparison.Ordinal) || IPAddress.TryParse(pattern, out _);

    // "10.0.0.*" is meant as addresses; it must not admit the name "10.0.0.evil.example".
    private static bool IsNumericPattern(string pattern) =>
        !pattern.AsSpan().ContainsAnyExcept(AddressPatternCharacters) && pattern.AsSpan().ContainsAnyInRange('0', '9');

    /// <summary>The host pattern that allows only what both allow, or null when neither is within the other. A pattern that could
    /// match names is not within an address rule, however alike they look.</summary>
    public static string? NarrowerHost(string first, string second) =>
        CoversHost(first, second) ? second : CoversHost(second, first) ? first : null;

    private static bool CoversHost(string wide, string narrow)
    {
        if (IsEverything(wide) || wide == narrow)
        {
            return true;
        }

        // One address is within a rule when the rule would grant it.
        if (IPAddress.TryParse(narrow, out _))
        {
            return MatchesHost(wide, narrow);
        }

        return IsAddressRule(wide) == IsAddressRule(narrow) && SshPatterns.Covers(wide, narrow)
            && (!IsNumericPattern(wide) || !narrow.AsSpan().ContainsAnyExcept(AddressPatternCharacters));
    }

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
    /// every path. A path with a <c>.</c>, <c>..</c> or empty segment is never granted.</summary>
    public static bool AllowsPath(ImmutableArray<string> patterns, string path)
    {
        if (path.Length == 0 || path.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        // "." and an empty segment name no directory of their own, so a wildcard would take them and match a level higher up.
        // Only the first segment, before the leading slash, is empty in a plain path.
        string[] segments = path.Split('/');
        for (int s = 0; s < segments.Length; s++)
        {
            if (segments[s] is "." or ".." || (s > 0 && segments[s].Length == 0))
            {
                return false;
            }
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
        a == b || (ignoreCase && char.IsAsciiLetter(a) && (a | 0x20) == (b | 0x20));
}
