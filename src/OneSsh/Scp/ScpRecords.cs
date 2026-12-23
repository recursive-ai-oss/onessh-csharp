using System.Buffers;
using System.Globalization;
using System.Text;

namespace RecursiveAI.OneSsh.Scp;

// The classic scp protocol has no specification. What is here was observed by running OpenSSH 10.6 scp -t and -f. The side
// that has the files sends records, each a line; the other answers every one, and the data of a file, with a status:
//   0x00, or 0x01 or 0x02 followed by a line of text (an error; after 0x02 the sender is gone).
//   "Cmmmm <size> <name>\n"  a file: mode in four octal digits, then <size> bytes of data and a status from the sender
//   "Dmmmm 0 <name>\n"       a directory, followed by its records
//   "E\n"                    the end of the directory
//   "T<mtime> 0 <atime> 0\n" times, in seconds, of the file or directory that follows
//   0x01/0x02 <text>\n       an error instead of a record

internal abstract record ScpRecord;

internal sealed record ScpFileRecord(int Mode, long Size, string Name) : ScpRecord;

internal sealed record ScpDirectoryRecord(int Mode, string Name) : ScpRecord;

internal sealed record ScpEndRecord : ScpRecord;

internal sealed record ScpTimesRecord(long Modified, long Accessed) : ScpRecord;

internal sealed record ScpErrorRecord(bool Fatal, string Message) : ScpRecord;

internal static class ScpText
{
    /// <summary>The longest line read: a record with a long name, or an error message with a long path.</summary>
    public const int MaxLineBytes = 8 * 1024;

    // The last second DateTime can hold.
    public const long MaxTime = 253402300799;

    private static readonly SearchValues<char> NotOnWindows = SearchValues.Create("<>:\"|?*");

    public static readonly UTF8Encoding Strict = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Text from the peer made safe to show: no control characters, and none of the characters that reorder or hide
    /// text on a terminal (Unicode format characters and line separators; CVE-2019-6109 is about output made to mislead).</summary>
    public static string Printable(ReadOnlySpan<byte> text)
    {
        var shown = new StringBuilder(Encoding.UTF8.GetString(text[..Math.Min(text.Length, 512)]));
        for (int i = 0; i < shown.Length; i++)
        {
            if (char.IsControl(shown[i])
                || char.GetUnicodeCategory(shown[i]) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                shown[i] = '?';
            }
        }

        return shown.ToString();
    }

    /// <summary>
    /// Why a name received from the other side must not be used as a file name, or null. Separators of both kinds and drive
    /// prefixes are refused on every system, so that a name means one entry of the directory it arrives in wherever it is
    /// written; <paramref name="windows"/> adds what Windows itself treats specially.
    /// </summary>
    public static string? NameRefusal(string name, bool windows)
    {
        if (name.Length == 0)
        {
            return "it is empty";
        }

        if (name is "." or "..")
        {
            return "it names a directory itself or its parent";
        }

        foreach (char c in name)
        {
            if (c is '/' or '\\')
            {
                return "it contains a path separator";
            }

            if (char.IsControl(c))
            {
                return "it contains a control character";
            }
        }

        if (name.Length >= 2 && name[1] == ':' && char.IsAsciiLetter(name[0]))
        {
            return "it starts with a drive letter";
        }

        if (!windows)
        {
            return null;
        }

        if (name.AsSpan().IndexOfAny(NotOnWindows) >= 0)
        {
            return "it contains a character Windows does not allow";
        }

        // Windows drops these, which would turn "x. " into "x" and ".. " into "..".
        if (name[^1] is '.' or ' ')
        {
            return "it ends in a dot or a space";
        }

        ReadOnlySpan<char> stem = name.AsSpan();
        int dot = stem.IndexOf('.');
        stem = (dot < 0 ? stem : stem[..dot]).TrimEnd(' ');
        bool device = stem.Equals("CON", StringComparison.OrdinalIgnoreCase) || stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("AUX", StringComparison.OrdinalIgnoreCase) || stem.Equals("NUL", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) || stem.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase)
            || (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase))
                && (char.IsAsciiDigit(stem[3]) || stem[3] is '¹' or '²' or '³'));
        return device ? "it is a device name" : null;
    }
}
