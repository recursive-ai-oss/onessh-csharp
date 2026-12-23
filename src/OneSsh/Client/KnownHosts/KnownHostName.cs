using System.Buffers;
using System.Globalization;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The names <c>known_hosts</c> lines are matched against.</summary>
internal static class KnownHostName
{
    public const int DefaultPort = 22;

    private static readonly SearchValues<char> Unwritable = SearchValues.Create(",*?![]|#@");

    /// <summary><c>host</c> for port 22, otherwise <c>[host]:port</c>, lower-cased as <c>ssh</c> does.</summary>
    public static string Format(string host, int port)
    {
        string lower = host.ToLowerInvariant();
        return port == DefaultPort ? lower : string.Create(CultureInfo.InvariantCulture, $"[{lower}]:{port}");
    }

    /// <summary>False for a name that would read back as a pattern, a list, a hash or two fields if written to a file.</summary>
    public static bool IsWritable(string host)
    {
        if (host.Length is 0 or > 1024 || host.AsSpan().ContainsAny(Unwritable))
        {
            return false;
        }

        foreach (char c in host)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The <c>*</c> and <c>?</c> patterns of ssh_config(5), PATTERNS. Time is bounded by the product of the lengths.</summary>
    public static bool Glob(ReadOnlySpan<char> pattern, ReadOnlySpan<char> text, bool ignoreCase)
    {
        int p = 0, t = 0, star = -1, resume = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                resume = t;
            }
            else if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]
                || (ignoreCase && char.ToLowerInvariant(pattern[p]) == char.ToLowerInvariant(text[t]))))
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
}
