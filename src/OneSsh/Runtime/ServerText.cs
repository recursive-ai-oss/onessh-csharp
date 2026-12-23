using System.Globalization;
using System.Text;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>Makes text a peer chose safe to show a person. This file is also compiled into the tool.</summary>
internal static class ServerText
{
    /// <summary>A control character, or one that reorders or hides text (Unicode format characters and line
    /// separators).</summary>
    public static bool IsUnsafe(Rune rune) => Rune.IsControl(rune)
        || Rune.GetUnicodeCategory(rune) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;

    /// <summary><paramref name="text"/> with every unsafe character but the tab replaced. With <paramref name="lines"/>, line
    /// feeds stay and carriage returns are dropped.</summary>
    public static string Clean(string text, bool lines = false, char replacement = '?')
    {
        var clean = new StringBuilder(text.Length);
        Span<char> units = stackalloc char[2]; // A rune is at most two UTF-16 units.
        foreach (Rune rune in text.EnumerateRunes())
        {
            if (rune.Value == '\t' || (lines && rune.Value == '\n') || !IsUnsafe(rune))
            {
                clean.Append(units[..rune.EncodeToUtf16(units)]);
            }
            else if (!(lines && rune.Value == '\r'))
            {
                clean.Append(replacement);
            }
        }

        return clean.ToString();
    }
}
