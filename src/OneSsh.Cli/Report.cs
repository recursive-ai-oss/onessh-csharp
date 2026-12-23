using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace RecursiveAI.OneSsh.Cli;

/// <summary>What the tool says on standard error. Much of it comes from the other end of a connection, so all of it is made safe
/// to show on a terminal.</summary>
internal static class Report
{
    public static bool Verbose { get; set; }

    public static void Error(string message) => Line("onessh: " + Clean(message));

    public static void Warning(string message) => Line("onessh: warning: " + Clean(message));

    public static void Note(string message) => Line(Clean(message));

    /// <summary>A server's login banner, its lines kept, on standard error as <c>ssh</c> writes it.</summary>
    public static void Banner(string text)
    {
        string clean = Clean(text, lines: true).TrimEnd('\n');
        if (clean.Length > 0)
        {
            Line(Console.IsErrorRedirected ? clean : clean.Replace("\n", "\r\n", StringComparison.Ordinal));
        }
    }

    public static void Debug(string message)
    {
        if (Verbose)
        {
            Line("onessh: debug: " + Clean(message));
        }
    }

    /// <summary>Replaces control and formatting characters, which could move the cursor, hide text or reorder it.</summary>
    public static string Clean(string text, bool lines = false)
    {
        var clean = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            bool keep = c == '\t' || (lines && c == '\n')
                || (!char.IsControl(c)
                    && char.GetUnicodeCategory(c) is not (UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator));
            if (keep)
            {
                clean.Append(c);
            }
            else if (!(lines && c == '\r'))
            {
                clean.Append('?');
            }
        }

        return clean.ToString();
    }

    public static bool IsExpected(Exception ex) => ex is SshException or IOException or SocketException or TimeoutException
        or ArgumentException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException
        or NotSupportedException or PlatformNotSupportedException or System.Security.Cryptography.CryptographicException
        or FormatException;

    /// <summary>The message, with what to do about it on this command line.</summary>
    public static string Describe(Exception ex)
    {
        Exception cause = ex is SshJumpHostException { InnerException: { } inner } ? inner : ex;
        return cause switch
        {
            // The library's text names its own calls; this one names what a command line can do.
            SshHostKeyUnknownException { CertificateAuthorityEntry: { } authority } unknown =>
                $"The host key of {unknown.Host}:{unknown.Port} is not known ({unknown.HostKey.TypeName} {unknown.HostKey.Fingerprint}). "
                + $"A certificate authority is trusted for this host ({authority}), but the server sent no certificate. "
                + "Check the fingerprint with the host's owner before adding the key to known_hosts.",
            SshHostKeyUnknownException unknown =>
                $"The host key of {unknown.Host}:{unknown.Port} is not known ({unknown.HostKey.TypeName} {unknown.HostKey.Fingerprint}). "
                + "After checking the fingerprint, run onessh from a terminal to be asked, or pass -o StrictHostKeyChecking=accept-new.",
            // A revoked key and a refused certificate are not met by editing what refused them.
            SshHostKeyMismatchException { Revoked: false, CertificateProblem: null } =>
                ex.Message + " If the change is expected, check the new key with the server's owner, then remove the old entry (ssh-keygen -R).",
            _ => ex.Message,
        };
    }

    private static void Line(string text)
    {
        try
        {
            // A carriage return too, because the terminal may be raw.
            Console.Error.Write(text + (Console.IsErrorRedirected ? "\n" : "\r\n"));
        }
        catch (IOException)
        {
            // Nowhere left to say it.
        }
    }
}
