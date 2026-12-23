using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.X11;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Lends an X display to a command or shell on the server, as <c>ssh -Y</c> does.</summary>
/// <remarks>
/// <para><b>This is trusted forwarding. A program on the server that reaches the display can do with it what any local program
/// can: read every keystroke, also those typed into other windows, take pictures of the screen, and type and click for you.</b>
/// So can anyone who controls the server. Forward only to a server you would trust with your whole desktop session. The
/// restricted ("untrusted") forwarding of <c>ssh -X</c> needs the X server's SECURITY extension and is not offered.</para>
/// <para>The server is given a random cookie made for the session, never the display's own. A channel the server opens reaches
/// the display only after its connection setup showed that cookie; the display's cookie then takes its place.</para>
/// </remarks>
public sealed record SshX11Forwarding
{
    private SshX11Forwarding(string display, string? authorityFile)
    {
        Display = display;
        AuthorityFile = authorityFile;
    }

    /// <summary>The display, in the forms of <c>DISPLAY</c>: <c>:0</c> (a Unix socket, or TCP port 6000 on Windows),
    /// <c>host:10.0</c> (TCP) or the path of a socket.</summary>
    public string Display { get; }

    /// <summary>The Xauthority file that holds the display's cookie. Null, or a file with no cookie for the display: none is sent,
    /// which a display admits only if it is set to.</summary>
    public string? AuthorityFile { get; }

    /// <summary>Whether the server may open one connection only (RFC 4254 section 6.3.1). Default false.</summary>
    public bool SingleConnection { get; init; }

    /// <summary>Trusted forwarding of a display; see the remarks on the class for what that lets the server do.</summary>
    /// <param name="display">As <see cref="Display"/>.</param>
    /// <param name="authorityFile">As <see cref="AuthorityFile"/>. It is read when a session starts.</param>
    /// <exception cref="ArgumentException"><paramref name="display"/> does not name a display.</exception>
    public static SshX11Forwarding Trusted(string display, string? authorityFile = null)
    {
        ArgumentNullException.ThrowIfNull(display);
        return IsDisplay(display)
            ? new(display, authorityFile)
            : throw new ArgumentException($"'{display}' does not name an X display; use a form such as :0 or host:10.0.", nameof(display));
    }

    /// <summary>Trusted forwarding of the display this process was given: <c>DISPLAY</c>, with the cookie from <c>XAUTHORITY</c>
    /// or <c>~/.Xauthority</c>. Null when <c>DISPLAY</c> is not set or does not name a display.</summary>
    public static SshX11Forwarding? TrustedFromEnvironment() => SshEnvironment.Process.X11Display();

    internal static bool IsDisplay(string display) => XDisplay.TryParse(display, !OperatingSystem.IsWindows(), File.Exists, out _);
}
