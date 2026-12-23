using System.Text;

namespace RecursiveAI.OneSsh.Scp;

/// <summary>The command line <c>scp</c> asks a server to run: <c>scp [-r] [-p] [-d] [-v] [-q] -t|-f [--] path</c>.</summary>
internal sealed record ScpCommand(bool Upload, bool Recursive, bool Preserve, bool TargetIsDirectory, string Path)
{
    private const int MaxCommandBytes = 8 * 1024;

    /// <summary>Null when the bytes are anything else, which then is an ordinary command.</summary>
    public static ScpCommand? TryParse(ReadOnlySpan<byte> command)
    {
        if (command.Length > MaxCommandBytes || !command.StartsWith("scp "u8))
        {
            return null;
        }

        List<string>? words = Split(command);
        if (words is null)
        {
            return null;
        }

        bool upload = false, download = false, recursive = false, preserve = false, directory = false;
        int i = 1;
        for (; i < words.Count && words[i].Length > 1 && words[i][0] == '-'; i++)
        {
            if (words[i] == "--")
            {
                i++;
                break;
            }

            foreach (char option in words[i].AsSpan(1))
            {
                switch (option)
                {
                    case 't': upload = true; break;
                    case 'f': download = true; break;
                    case 'r': recursive = true; break;
                    case 'p': preserve = true; break;
                    case 'd': directory = true; break;
                    case 'v' or 'q': break;
                    default: return null;
                }
            }
        }

        return upload != download && i == words.Count - 1 ? new(upload, recursive, preserve, directory, words[i]) : null;
    }

    // The quoting of a POSIX shell and nothing else of it: no variables, wildcards or operators mean anything here.
    private static List<string>? Split(ReadOnlySpan<byte> command)
    {
        string text;
        try
        {
            text = ScpText.Strict.GetString(command);
        }
        catch (ArgumentException)
        {
            return null;
        }

        var words = new List<string>();
        var word = new StringBuilder();
        bool inWord = false;
        char quote = '\0';
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (quote == '\'')
            {
                if (c == quote)
                {
                    quote = '\0';
                }
                else
                {
                    word.Append(c);
                }
            }
            else if (c == '\\' && i + 1 < text.Length && (quote == '\0' || text[i + 1] is '"' or '\\' or '$' or '`'))
            {
                word.Append(text[++i]);
                inWord = true;
            }
            else if (quote == '"')
            {
                if (c == quote)
                {
                    quote = '\0';
                }
                else
                {
                    word.Append(c);
                }
            }
            else if (c is '\'' or '"')
            {
                quote = c;
                inWord = true;
            }
            else if (c is ' ' or '\t')
            {
                if (inWord)
                {
                    words.Add(word.ToString());
                    word.Clear();
                    inWord = false;
                }
            }
            else
            {
                word.Append(c);
                inWord = true;
            }
        }

        if (quote != '\0')
        {
            return null;
        }

        if (inWord)
        {
            words.Add(word.ToString());
        }

        return words;
    }
}
