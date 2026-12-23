using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Protocol.Connection;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Where a forward may go once the policy has granted the name sent. The name's owner decides what it resolves to, so a
/// grant for a name alone does not reach this host or the networks behind it.</summary>
internal static class ForwardAddresses
{
    /// <summary>True for an address that may be connected to on a grant of <paramref name="name"/>, which the policy has already
    /// matched against <paramref name="rules"/>.</summary>
    public static bool Permits(ImmutableArray<SshForwardRule> rules, string name, uint port, IPAddress address, Func<IReadOnlySet<IPAddress>> ownAddresses)
    {
        IPAddress actual = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        if (IsPublic(actual) && !ownAddresses().Contains(actual))
        {
            return true;
        }

        // Granted as an address, by itself.
        if (PolicyRules.AllowsHost(rules, actual.ToString(), port))
        {
            return true;
        }

        // RFC 6761 §6.3: localhost is loopback by definition, whoever resolves it.
        if (IPAddress.IsLoopback(actual) && (name.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || name.Equals("localhost.", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return rules.Any(rule => rule.AllowNonPublicAddresses && PolicyRules.AllowsHost([rule], name, port));
    }

    /// <summary>False for addresses that are not on the public internet (IANA special-purpose registries), and for forms that carry
    /// an IPv4 address that is not.</summary>
    public static bool IsPublic(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return IsPublic(address.MapToIPv4());
        }

        byte[] b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(b[0] is 0 or 10 or 127 or >= 224
                || (b[0] == 100 && b[1] is >= 64 and < 128)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 172 && b[1] is >= 16 and < 32)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                || (b[0] == 198 && b[1] is 18 or 19));
        }

        // Only global unicast, 2000::/3, is public: that leaves out ::, ::1, link-local, site-local, unique local, multicast and
        // the translation prefixes under 64:ff9b::/32, except the well-known one, which names an IPv4 address.
        if (b.AsSpan(0, 12).SequenceEqual((ReadOnlySpan<byte>)[0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]))
        {
            return IsPublic(new IPAddress(b.AsSpan(12, 4)));
        }

        if ((b[0] & 0xe0) != 0x20)
        {
            return false;
        }

        // 6to4 (2002::/16) routes to the IPv4 address it holds.
        return !(b[0] == 0x20 && b[1] == 0x02) || IsPublic(new IPAddress(b.AsSpan(2, 4)));
    }

    /// <summary>The addresses to listen on for a <c>tcpip-forward</c> of <paramref name="address"/> (RFC 4254 §7.1), or null when it is
    /// a name. Without gateway ports every request is served on loopback, as sshd does with <c>GatewayPorts no</c>.</summary>
    public static IPAddress[]? ListenOn(string address, bool gatewayPorts)
    {
        IPAddress[] loopback = [IPAddress.Loopback, IPAddress.IPv6Loopback];
        bool literal = IPAddress.TryParse(address, out IPAddress? parsed);
        if (address.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return loopback;
        }

        if (!gatewayPorts)
        {
            return !literal || parsed!.Equals(IPAddress.IPv6Any) ? loopback
                : parsed.AddressFamily == AddressFamily.InterNetwork ? [IPAddress.IsLoopback(parsed) ? parsed : IPAddress.Loopback]
                : [IPAddress.IPv6Loopback];
        }

        return address is "" or "*" ? [IPAddress.Any, IPAddress.IPv6Any] : literal ? [parsed!] : null;
    }

    /// <summary>The addresses of this host's interfaces, which may well be public and reach services of its own.</summary>
    public static IReadOnlySet<IPAddress> OwnAddresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(i => i.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6
                ? new IPAddress(u.Address.GetAddressBytes())
                : u.Address)
            .ToHashSet();
}
