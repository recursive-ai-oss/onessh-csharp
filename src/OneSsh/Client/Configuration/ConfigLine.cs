using System.Text;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Splits one line into its keyword and arguments. The quoting rules are ssh_config(5)'s; the corners are as observed
/// against OpenSSH 10.6.</summary>
internal static class ConfigLine
{
    /// <summary>The keyword, in lower case, and the unsplit remainder; null for a blank line or a comment.</summary>
    public static (string Keyword, string Arguments)? Split(string line)
    {
        ReadOnlySpan<char> rest = line.AsSpan().TrimEnd(" \t\r\n\f").TrimStart(" \t\r");
        if (rest.Length == 0 || rest[0] == '#')
        {
            return null;
        }

        string keyword = NextWord(ref rest);
        if (keyword.Length == 0)
        {
            // A line that starts with "=" is read past it.
            keyword = NextWord(ref rest);
        }

        return (keyword.ToLowerInvariant(), rest.ToString());
    }

    private static string NextWord(ref ReadOnlySpan<char> rest)
    {
        ReadOnlySpan<char> word;
        if (rest.Length > 0 && rest[0] == '"')
        {
            int close = rest[1..].IndexOf('"');
            word = close < 0 ? rest[1..] : rest.Slice(1, close);
            rest = close < 0 ? default : rest[(close + 2)..].TrimStart(" \t\r");
            return word.ToString();
        }

        int end = rest.IndexOfAny(" \t\r=");
        if (end < 0)
        {
            word = rest;
            rest = default;
            return word.ToString();
        }

        word = rest[..end];
        bool equals = rest[end] == '=';
        rest = rest[(end + 1)..].TrimStart(" \t\r");
        // Keyword and value are separated by white space or exactly one "=", which may have white space around it.
        if (!equals && rest.Length > 0 && rest[0] == '=')
        {
            rest = rest[1..].TrimStart(" \t\r");
        }

        return word.ToString();
    }

    /// <summary>The arguments. Single and double quotes group, a backslash escapes a quote, a backslash or (outside quotes) a
    /// space, and <c>#</c> at the start of an argument starts a comment.</summary>
    /// <exception cref="FormatException">A quote is not closed.</exception>
    public static List<string> Arguments(string rest, bool comments = true)
    {
        var arguments = new List<string>();
        var current = new StringBuilder();
        int i = 0;
        while (i < rest.Length)
        {
            if (rest[i] is ' ' or '\t')
            {
                i++;
                continue;
            }

            if (rest[i] == '#' && comments)
            {
                break;
            }

            current.Clear();
            char quote = '\0';
            for (; i < rest.Length; i++)
            {
                char c = rest[i];
                if (c == '\\' && i + 1 < rest.Length && (rest[i + 1] is '"' or '\'' or '\\' || (quote == '\0' && rest[i + 1] == ' ')))
                {
                    current.Append(rest[++i]);
                }
                else if (quote == '\0' && c is ' ' or '\t')
                {
                    break;
                }
                else if (quote == '\0' && c is '"' or '\'')
                {
                    quote = c;
                }
                else if (c == quote)
                {
                    quote = '\0';
                }
                else
                {
                    current.Append(c);
                }
            }

            if (quote != '\0')
            {
                throw new FormatException("a quote is not closed");
            }

            arguments.Add(current.ToString());
        }

        return arguments;
    }
}
