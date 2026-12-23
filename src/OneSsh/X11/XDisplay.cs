using System.Globalization;

namespace RecursiveAI.OneSsh.X11;

/// <summary>Where a <c>DISPLAY</c> value points: a Unix socket or a TCP host, and the screen.</summary>
internal sealed record XDisplay(string? Host, string? SocketPath, int Number, int Screen)
{
    /// <summary>Display <c>n</c> listens on TCP port 6000 + n.</summary>
    public const int BasePort = 6000;

    public const int MaxNumber = ushort.MaxValue - BasePort;

    public const int MaxScreen = 255;

    private const int MaxLength = 1024;

    public int Port => BasePort + Number;

    /// <summary>Reads <c>[protocol/][host]:number[.screen]</c>, or the path of a socket as macOS sets it.</summary>
    /// <param name="text">The value of <c>DISPLAY</c>.</param>
    /// <param name="unixSockets">False where a display without a host is reached over TCP (Windows).</param>
    /// <param name="exists">Whether there is a file of this name, asked only for a value that starts with a slash.</param>
    /// <param name="display">The result.</param>
    public static bool TryParse(string text, bool unixSockets, Func<string, bool> exists, out XDisplay? display)
    {
        display = null;
        if (text.Length is 0 or > MaxLength || text.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        int colon = text.LastIndexOf(':');
        if (colon < 0 || !TryNumbers(text.AsSpan(colon + 1), out int number, out int screen))
        {
            return false;
        }

        if (text[0] == '/')
        {
            // The launchd socket of macOS is named with the display number; another may be named without it.
            display = new(null, exists(text) ? text : text[..colon], number, screen);
            return true;
        }

        string host = text[..colon];
        if (host.Length == 0 || host == "unix" || host.EndsWith("/unix", StringComparison.Ordinal))
        {
            display = unixSockets
                ? new(null, "/tmp/.X11-unix/X" + number.ToString(CultureInfo.InvariantCulture), number, screen)
                : new("localhost", null, number, screen);
            return true;
        }

        foreach (string protocol in (ReadOnlySpan<string>)["tcp/", "inet/", "inet6/"])
        {
            if (host.StartsWith(protocol, StringComparison.Ordinal))
            {
                host = host[protocol.Length..];
                break;
            }
        }

        if (host.Length > 2 && host[0] == '[' && host[^1] == ']')
        {
            host = host[1..^1];
        }

        // A name or an address. A trailing colon is the DECnet form, host::n.
        if (host.Length == 0 || host[^1] == ':')
        {
            return false;
        }

        foreach (char c in host)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_' or ':' or '%'))
            {
                return false;
            }
        }

        display = new(host, null, number, screen);
        return true;
    }

    private static bool TryNumbers(ReadOnlySpan<char> text, out int number, out int screen)
    {
        screen = 0;
        int dot = text.IndexOf('.');
        ReadOnlySpan<char> first = dot < 0 ? text : text[..dot];
        return int.TryParse(first, NumberStyles.None, CultureInfo.InvariantCulture, out number)
            && number <= MaxNumber
            && (dot < 0 || (int.TryParse(text[(dot + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out screen) && screen <= MaxScreen));
    }
}
