using System.Diagnostics;
using System.Net;
using System.Text;
using RecursiveAI.OneSsh.X11;

namespace OneSsh.Fuzz;

/// <summary>X11 forwarding's input: the setup message a program on the server sends, an Xauthority file and a
/// <c>DISPLAY</c> value. Nothing is thrown and a setup is never longer than its bound.</summary>
internal static class X11Target
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        int used = XSetup.TryRead(data, out XSetup? setup);
        if (used > XSetup.MaxLength || used > data.Length || (used == 0 && data.Length >= XSetup.MaxLength) || (used > 0) != (setup is not null))
        {
            throw new UnreachableException("A setup out of bounds.");
        }

        if (setup is not null && XSetup.TryRead(setup.Encode(), out _) != used)
        {
            throw new UnreachableException("A setup that does not survive being written.");
        }

        XAuthority.FindCookie(data, 0, "host"u8, local: true, [IPAddress.Loopback, IPAddress.IPv6Loopback]);
        XDisplay.TryParse(Encoding.UTF8.GetString(data), unixSockets: true, static _ => false, out _);
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllBytes(Path.Combine(directory, "setup"), new XSetup((byte)'l', 11, 0, "MIT-MAGIC-COOKIE-1"u8.ToArray(), new byte[16]).Encode());
        File.WriteAllBytes(Path.Combine(directory, "authority"), XAuthority.Create("host", 0, XAuthority.CookieProtocol, new byte[16]));
        File.WriteAllText(Path.Combine(directory, "display"), "tcp/localhost:10.0");
    }
}
