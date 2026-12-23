using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>A destination as ssh(1) writes it: <c>[user@]host</c> or <c>ssh://[user@]host[:port]</c>.</summary>
/// <param name="User">The user named, or null.</param>
/// <param name="Host">The host, without brackets.</param>
/// <param name="Port">The port named, or null.</param>
internal sealed record SshDestination(string? User, string Host, int? Port)
{
    private const string Scheme = "ssh://";

    // Characters no host name or address contains but a shell acts on: destinations often come from URLs nobody typed, and later
    // features hand the host to a proxy command.
    private const string Refused = "'\"`$\\;&<>|(){}/?#@[]";

    /// <summary>Parses <paramref name="destination"/>. The messages do not repeat it: it may hold a password someone put there by
    /// mistake.</summary>
    /// <exception cref="ArgumentException">It is not one of the two forms.</exception>
    public static SshDestination Parse(string destination)
    {
        ArgumentException.ThrowIfNullOrEmpty(destination);
        if (destination.StartsWith(Scheme, StringComparison.Ordinal))
        {
            return ParseUri(destination[Scheme.Length..]);
        }

        if (destination.Contains("://", StringComparison.Ordinal))
        {
            throw Invalid("only the ssh:// scheme is supported");
        }

        int at = destination.LastIndexOf('@');
        string host = destination[(at + 1)..];
        if (host.StartsWith('[') && host.EndsWith(']'))
        {
            host = Address(host[1..^1]);
        }
        else
        {
            CheckHost(host);
        }

        return new SshDestination(at < 0 ? null : CheckUser(destination[..at]), host, null);
    }

    private static SshDestination ParseUri(string rest)
    {
        // A lone slash is an empty path, which ssh accepts.
        if (rest.EndsWith('/'))
        {
            rest = rest[..^1];
        }

        if (rest.AsSpan().IndexOfAny('/', '?', '#') >= 0)
        {
            throw Invalid("an ssh:// destination takes no path, query or fragment");
        }

        string? user = null;
        int at = rest.IndexOf('@', StringComparison.Ordinal);
        if (at >= 0)
        {
            string info = rest[..at];
            if (info.AsSpan().IndexOfAny(':', ';') >= 0)
            {
                throw Invalid("the user part takes no password or parameters");
            }

            user = CheckUser(Uri.UnescapeDataString(info));
            rest = rest[(at + 1)..];
        }

        string host;
        string? port = null;
        if (rest.StartsWith('['))
        {
            int close = rest.IndexOf(']', StringComparison.Ordinal);
            if (close < 0 || (close + 1 < rest.Length && rest[close + 1] != ':'))
            {
                throw Invalid("the brackets around the address do not match");
            }

            // RFC 6874: the % before a zone identifier is written %25 in a URI.
            host = Address(rest[1..close].Replace("%25", "%", StringComparison.Ordinal));
            port = close + 1 < rest.Length ? rest[(close + 2)..] : null;
        }
        else
        {
            int colon = rest.IndexOf(':', StringComparison.Ordinal);
            if (colon >= 0 && rest.IndexOf(':', colon + 1) >= 0)
            {
                throw Invalid("an IPv6 address goes in brackets");
            }

            host = colon < 0 ? rest : rest[..colon];
            port = colon < 0 ? null : rest[(colon + 1)..];
            if (host.Contains('%', StringComparison.Ordinal))
            {
                throw Invalid("the host name is not percent-encoded");
            }

            CheckHost(host);
        }

        int? number = null;
        if (!string.IsNullOrEmpty(port))
        {
            number = int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value is >= 1 and <= 65535
                ? value
                : throw Invalid("the port is not a number from 1 to 65535");
        }

        return new SshDestination(user, host, number);
    }

    /// <summary>As <see cref="Parse"/>, also taking <c>:port</c> without the <c>ssh://</c>: for explicit settings, where no
    /// alias can be meant.</summary>
    public static SshDestination ParseWithPort(string destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return Parse(destination);
        }

        int at = destination.LastIndexOf('@');
        string rest = destination[(at + 1)..];
        int colon = rest.LastIndexOf(':');
        bool bracketed = rest.StartsWith('[');
        bool hasPort = colon >= 0 && (bracketed ? rest.LastIndexOf(']') == colon - 1 : rest.IndexOf(':') == colon);
        int? port = null;
        if (hasPort)
        {
            port = int.TryParse(rest.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value is >= 1 and <= 65535
                ? value
                : throw Invalid("the port is not a number from 1 to 65535");
            rest = rest[..colon];
        }

        string host = bracketed
            ? rest.EndsWith(']') ? Address(rest[1..^1]) : throw Invalid("the brackets around the address do not match")
            : CheckHost(rest);
        return new SshDestination(at >= 0 ? CheckUser(destination[..at]) : null, host, port);
    }

    private static string Address(string text) =>
        text.AsSpan().IndexOfAny('[', ']') < 0 && IPAddress.TryParse(text, out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetworkV6
            ? CheckHost(text)
            : throw Invalid("only an IPv6 address goes in brackets");

    private static string CheckHost(string host)
    {
        if (host.Length == 0)
        {
            throw Invalid("no host is named");
        }

        if (host[0] == '-' || host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || Refused.Contains(c, StringComparison.Ordinal)))
        {
            throw Invalid("the host name has characters that are not allowed");
        }

        try
        {
            // The host stays as typed, which is what ssh_config's Host lines match.
            _ = HostAddress.Address(host);
        }
        catch (ArgumentException)
        {
            throw Invalid("it reads as an IP address, with a scope (%) that is not one");
        }

        return host;
    }

    private static string CheckUser(string user)
    {
        if (user.Length == 0 || user[0] == '-' || user.Any(char.IsControl))
        {
            throw Invalid("the user name is empty or has characters that are not allowed");
        }

        return user;
    }

    private static ArgumentException Invalid(string why) => new($"Not an SSH destination ([user@]host or ssh://[user@]host[:port]): {why}.");
}
