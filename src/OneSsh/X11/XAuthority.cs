using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace RecursiveAI.OneSsh.X11;

/// <summary>The Xauthority file of X.Org's libXau: entries of a two-byte address family and four byte strings (address, display
/// number, authorization name and data), each with a two-byte length, most significant byte first.</summary>
internal static class XAuthority
{
    public const string CookieProtocol = "MIT-MAGIC-COOKIE-1";

    public const long MaxFileLength = 1024 * 1024;

    private const ushort Internet = 0;
    private const ushort Internet6 = 6;
    private const ushort Local = 256;
    private const ushort Wild = 65535;

    /// <summary>The cookie of the first entry for a display, or null.</summary>
    /// <param name="file">The file's bytes. A truncated entry ends the search.</param>
    /// <param name="number">The display number.</param>
    /// <param name="hostName">This host's name, for entries of local connections.</param>
    /// <param name="local">Whether the display is reached over a Unix socket or loopback.</param>
    /// <param name="addresses">The display's addresses when it is reached over TCP.</param>
    public static byte[]? FindCookie(
        ReadOnlySpan<byte> file, int number, ReadOnlySpan<byte> hostName, bool local, IReadOnlyList<IPAddress> addresses)
    {
        Span<byte> wanted = stackalloc byte[11]; // the digits of an int
        number.TryFormat(wanted, out int digits, default, CultureInfo.InvariantCulture);
        wanted = wanted[..digits];
        while (file.Length >= 2)
        {
            ushort family = BinaryPrimitives.ReadUInt16BigEndian(file);
            file = file[2..];
            if (!TryTake(ref file, out ReadOnlySpan<byte> address) || !TryTake(ref file, out ReadOnlySpan<byte> display)
                || !TryTake(ref file, out ReadOnlySpan<byte> name) || !TryTake(ref file, out ReadOnlySpan<byte> data))
            {
                break;
            }

            if (!name.SequenceEqual("MIT-MAGIC-COOKIE-1"u8) || data.Length is 0 or > XSetup.MaxFieldLength
                || (!display.IsEmpty && !display.SequenceEqual(wanted)))
            {
                continue;
            }

            bool matches = family switch
            {
                Wild => true,
                Local => local && address.SequenceEqual(hostName),
                Internet => Contains(addresses, AddressFamily.InterNetwork, address),
                Internet6 => Contains(addresses, AddressFamily.InterNetworkV6, address),
                _ => false,
            };
            if (matches)
            {
                return data.ToArray();
            }
        }

        return null;
    }

    /// <summary>A file that holds one cookie for a display of this host.</summary>
    public static byte[] Create(string hostName, int number, string protocol, ReadOnlySpan<byte> data)
    {
        byte[] host = Encoding.UTF8.GetBytes(hostName);
        byte[] display = Encoding.ASCII.GetBytes(number.ToString(CultureInfo.InvariantCulture));
        byte[] name = Encoding.ASCII.GetBytes(protocol);
        var file = new MemoryStream();

        // The entry libXau writes for a local display, and one that still matches if the host is renamed.
        foreach ((ushort family, byte[] address) in (ReadOnlySpan<(ushort, byte[])>)[(Local, host), (Wild, [])])
        {
            Put(file, family);
            foreach (ReadOnlySpan<byte> field in (ReadOnlySpan<byte[]>)[address, display, name])
            {
                Put(file, (ushort)field.Length);
                file.Write(field);
            }

            Put(file, (ushort)data.Length);
            file.Write(data);
        }

        return file.ToArray();
    }

    private static void Put(MemoryStream to, ushort value)
    {
        to.WriteByte((byte)(value >> 8));
        to.WriteByte((byte)value);
    }

    private static bool TryTake(ref ReadOnlySpan<byte> from, out ReadOnlySpan<byte> field)
    {
        field = default;
        if (from.Length < 2 || from.Length - 2 < BinaryPrimitives.ReadUInt16BigEndian(from))
        {
            return false;
        }

        field = from.Slice(2, BinaryPrimitives.ReadUInt16BigEndian(from));
        from = from[(2 + field.Length)..];
        return true;
    }

    private static bool Contains(IReadOnlyList<IPAddress> addresses, AddressFamily family, ReadOnlySpan<byte> bytes)
    {
        foreach (IPAddress address in addresses)
        {
            if (address.AddressFamily == family && bytes.SequenceEqual(address.GetAddressBytes()))
            {
                return true;
            }
        }

        return false;
    }
}
