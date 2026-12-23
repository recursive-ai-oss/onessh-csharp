using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>Reads a host string once, the way the socket layer does, so that what settings, host key files, certificates and
/// pins are matched against is what is connected to.</summary>
internal static class HostAddress
{
    /// <summary>The address <paramref name="host"/> stands for, or null when it is a name. It is left as written when it differs
    /// from the usual form in case alone, and otherwise written the usual way (observed against OpenSSH 10.6). Every
    /// spelling .NET reads as an address counts, such as <c>127.1</c> or <c>0x7f.1</c>. A scope (<c>%zone</c>) is kept on a
    /// link-local IPv6 address only, and dropped when it is a number on any other. A link-local scope may name an interface
    /// that is not here, because the address may be for a jump host or a proxy command to reach.
    /// One pair of brackets around an IPv6 address, as <c>Uri.Host</c> gives it, is taken off.</summary>
    /// <exception cref="ArgumentException">It holds a control character or other brackets, or it would be read as an address
    /// although it is not one that can be meant: its scope is not one a link-local address can have (a number or an interface's
    /// name), or it has a port.</exception>
    public static string? Address(string host) =>
        Usual(host) is not { } usual ? null : usual.Equals(host, StringComparison.OrdinalIgnoreCase) ? host : usual;

    private static string? Usual(string host)
    {
        // The system resolver takes a C string: a NUL would have the whole matched and only its start connected to.
        Check(host);
        if (host.AsSpan().IndexOfAny('[', ']') >= 0)
        {
            return host is ['[', .. var inner, ']'] && inner.AsSpan().IndexOfAny('[', ']') < 0
                && IPAddress.TryParse(inner, out IPAddress? bracketed) && bracketed.AddressFamily == AddressFamily.InterNetworkV6
                    ? Usual(inner)
                    : throw Invalid();
        }

        // .NET takes any text after "%" as a scope and ignores what it does not know, so "::1%.example.com" is ::1 to a
        // socket while a pattern for *.example.com matches it. A resolver also takes a dotted address with a final dot.
        if (!IPAddress.TryParse(host, out IPAddress? address)
            && !(host.EndsWith('.') && IPAddress.TryParse(host.AsSpan(0, host.Length - 1), out address)
                && address.AddressFamily == AddressFamily.InterNetwork))
        {
            return null;
        }

        int percent = host.IndexOf('%', StringComparison.Ordinal);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return address.ToString();
        }

        var bare = new IPAddress(address.GetAddressBytes());
        if (percent < 0)
        {
            return bare.ToString();
        }

        ReadOnlySpan<char> zone = host.AsSpan(percent + 1);
        bool scoped = bare.IsIPv6LinkLocal || (bare.IsIPv6Multicast && (bare.GetAddressBytes()[1] & 0x0f) == 2);
        if (!zone.IsEmpty && !zone.ContainsAnyExceptInRange('0', '9'))
        {
            return uint.TryParse(zone, NumberStyles.None, CultureInfo.InvariantCulture, out uint number)
                ? scoped && number != 0 ? $"{bare}%{number.ToString(CultureInfo.InvariantCulture)}" : bare.ToString()
                : throw Invalid();
        }

        // .NET gives a name a scope number only when a network interface here has that name.
        return scoped && (address.ScopeId != 0 || IsInterfaceName(zone)) ? $"{bare}%{zone}" : throw Invalid();
    }

    // What an interface elsewhere may be called without being able to pass for part of a domain name: at most 15 characters,
    // and a dot only before a number, as for a VLAN (eth0.100).
    private static bool IsInterfaceName(ReadOnlySpan<char> zone)
    {
        int dot = zone.IndexOf('.');
        ReadOnlySpan<char> name = dot < 0 ? zone : zone[..dot];
        ReadOnlySpan<char> unit = dot < 0 ? default : zone[(dot + 1)..];
        if (zone.Length > 15 || name.IsEmpty || (dot >= 0 && (unit.IsEmpty || unit.ContainsAnyExceptInRange('0', '9'))))
        {
            return false;
        }

        foreach (char c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary><see cref="Address"/> for an address, and a name as it is.</summary>
    /// <exception cref="ArgumentException">As <see cref="Address"/>.</exception>
    [return: NotNullIfNotNull(nameof(host))]
    public static string? Canonical(string? host) => host is null ? null : Address(host) ?? host;

    /// <summary>Refuses a host or listen address with a control character in it.</summary>
    /// <exception cref="ArgumentException">It has one.</exception>
    public static void Check(string host)
    {
        if (host.Any(char.IsControl))
        {
            throw new ArgumentException("The host has a control character in it.");
        }
    }

    /// <summary>Refuses a socket path with a NUL, at which whoever opens it would stop reading.</summary>
    /// <exception cref="ArgumentException">It has one.</exception>
    public static void CheckPath(string path)
    {
        if (path.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("The socket path has a NUL in it.");
        }
    }

    private static ArgumentException Invalid() => new(
        "The host is not a usable name or IP address: a scope (%) names a network interface of a link-local IPv6 address, "
        + "brackets go around an IPv6 address only, and a port does not belong in a host.");
}
