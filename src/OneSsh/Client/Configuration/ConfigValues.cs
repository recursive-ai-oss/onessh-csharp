using System.Collections.Immutable;
using System.Globalization;
using System.Linq;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Argument syntax. Every method throws <see cref="FormatException"/> with what is wrong.</summary>
internal static class ConfigValues
{
    public static string One(IReadOnlyList<string> args) => args switch
    {
        [] => throw new FormatException("an argument is missing"),
        [{ Length: 0 }] => throw new FormatException("an argument is empty"),
        [var only] => only,
        _ => throw new FormatException("there are extra arguments"),
    };

    public static string Lower(IReadOnlyList<string> args) => One(args).ToLowerInvariant();

    /// <summary><c>yes</c>, <c>no</c>, <c>true</c>, <c>false</c>, or one of <paramref name="also"/> (an entry
    /// <c>a=b</c> reads a as b).</summary>
    public static string Flag(IReadOnlyList<string> args, params ReadOnlySpan<string> also)
    {
        string value = Lower(args);
        if (value is "yes" or "true")
        {
            return "yes";
        }

        if (value is "no" or "false")
        {
            return "no";
        }

        foreach (string entry in also)
        {
            int equals = entry.IndexOf('=', StringComparison.Ordinal);
            if (value.AsSpan().SequenceEqual(equals < 0 ? entry : entry.AsSpan(0, equals)))
            {
                return equals < 0 ? value : entry[(equals + 1)..];
            }
        }

        throw new FormatException($"\"{value}\" is not a value of this keyword");
    }

    public static string Choice(IReadOnlyList<string> args, params ReadOnlySpan<string> choices)
    {
        string value = Lower(args);
        foreach (string choice in choices)
        {
            if (value == choice)
            {
                return value;
            }
        }

        throw new FormatException($"\"{value}\" is not a value of this keyword");
    }

    public static int Integer(string text, int minimum, int maximum = int.MaxValue) =>
        int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int value) && value >= minimum && value <= maximum
            ? value
            : throw new FormatException($"\"{text}\" is not a number from {minimum} to {maximum}");

    public static string Number(IReadOnlyList<string> args, int minimum) =>
        Integer(One(args), minimum).ToString(CultureInfo.InvariantCulture);

    public static int Port(string text, int minimum = 1) => Integer(text, minimum, 65535);

    /// <summary>sshd_config(5) TIME FORMATS: numbers with s, m, h, d or w, added up. Returns seconds.</summary>
    public static long Time(string text)
    {
        long total = 0;
        int i = 0;
        while (i < text.Length)
        {
            int start = i;
            long number = 0;
            while (i < text.Length && char.IsAsciiDigit(text[i]) && number <= int.MaxValue)
            {
                number = (number * 10) + (text[i++] - '0');
            }

            long unit = i == text.Length ? 1 : char.ToLowerInvariant(text[i++]) switch
            {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86400,
                'w' => 604800,
                _ => 0,
            };
            if (start == i || !char.IsAsciiDigit(text[start]) || unit == 0 || number > int.MaxValue
                || (total += number * unit) > int.MaxValue)
            {
                throw new FormatException($"\"{text}\" is not a time");
            }
        }

        return text.Length > 0 ? total : throw new FormatException("a time is missing");
    }

    public static string Seconds(IReadOnlyList<string> args) => Time(One(args)).ToString(CultureInfo.InvariantCulture);

    /// <summary>ssh_config(5) CanonicalDomains: domain names, or "none" alone.</summary>
    public static ImmutableArray<string> CanonicalDomains(IReadOnlyList<string> args)
    {
        if (args.Count == 0 || (args.Count > 1 && args.Any(static a => a.Equals("none", StringComparison.OrdinalIgnoreCase))))
        {
            throw new FormatException(args.Count == 0 ? "an argument is missing" : "\"none\" must be alone");
        }

        foreach (string domain in args)
        {
            if (domain.Length == 0 || domain[0] is '-' or '.' || !domain.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            {
                throw new FormatException($"\"{domain}\" is not a domain name");
            }
        }

        return [.. args];
    }

    /// <summary>CanonicalizePermittedCNAMEs: <c>sources:targets</c> pattern lists, or "none" alone, in lower case as ssh keeps
    /// them (observed).</summary>
    public static ImmutableArray<string> PermittedCnames(IReadOnlyList<string> args)
    {
        ImmutableArray<string> rules = [.. args.Select(static a => a.ToLowerInvariant())];
        if (rules is ["none"])
        {
            return rules;
        }

        return !rules.IsEmpty && rules.All(static r => r.IndexOf(':', StringComparison.Ordinal) is var colon && colon > 0 && colon < r.Length - 1)
            ? rules
            : throw new FormatException("each rule is source_domains:target_domains, and \"none\" is alone");
    }

    /// <summary>ChannelTimeout: <c>type=interval</c> pairs, kept as written, or "none" alone.</summary>
    public static ImmutableArray<string> ChannelTimeouts(IReadOnlyList<string> args)
    {
        if (args is [var only] && only.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            return ["none"];
        }

        if (args.Count == 0)
        {
            throw new FormatException("an argument is missing");
        }

        foreach (string pair in args)
        {
            _ = ChannelTimeout(pair);
        }

        return [.. args];
    }

    public static SshChannelTimeout ChannelTimeout(string pair)
    {
        int equals = pair.IndexOf('=', StringComparison.Ordinal);
        return equals > 0
            ? new SshChannelTimeout(pair[..equals], TimeSpan.FromSeconds(Time(pair[(equals + 1)..])))
            : throw new FormatException($"\"{pair}\" is not a channel type, \"=\" and an interval");
    }

    /// <summary><c>RekeyLimit</c>: bytes with K, M, G or T (or <c>default</c>), and optionally a time (or <c>none</c>).</summary>
    public static ImmutableArray<string> RekeyLimit(IReadOnlyList<string> args)
    {
        if (args.Count is < 1 or > 2)
        {
            throw new FormatException("one or two arguments are needed");
        }

        long bytes = 0;
        string text = args[0];
        if (!text.Equals("default", StringComparison.OrdinalIgnoreCase))
        {
            int shift = text.Length == 0 ? 0 : char.ToUpperInvariant(text[^1]) switch { 'K' => 10, 'M' => 20, 'G' => 30, 'T' => 40, _ => 0 };
            if (!long.TryParse(text.AsSpan(0, text.Length - (shift == 0 ? 0 : 1)), NumberStyles.None, CultureInfo.InvariantCulture, out bytes)
                || bytes > long.MaxValue >> shift || (bytes != 0 && bytes << shift < 16))
            {
                throw new FormatException($"\"{text}\" is not a rekey limit");
            }

            bytes <<= shift;
        }

        long seconds = args.Count < 2 || args[1].Equals("none", StringComparison.OrdinalIgnoreCase) ? 0 : Time(args[1]);
        return [bytes.ToString(CultureInfo.InvariantCulture), seconds.ToString(CultureInfo.InvariantCulture)];
    }

    /// <summary><c>[bind_address:]port</c>, or a socket path when the text has a slash.</summary>
    public static (string? Address, int? Port, string? Path) Listen(string text, int minimumPort)
    {
        if (text.Contains('/', StringComparison.Ordinal))
        {
            return (null, null, text);
        }

        if (text.StartsWith('['))
        {
            int close = text.IndexOf("]:", StringComparison.Ordinal);
            return close < 0
                ? throw new FormatException($"\"{text}\" is not an address and port")
                : (text[1..close], Port(text[(close + 2)..], minimumPort), null);
        }

        int colon = text.IndexOf(':', StringComparison.Ordinal);
        return colon < 0 ? (null, Port(text, minimumPort), null) : (text[..colon], Port(text[(colon + 1)..], minimumPort), null);
    }

    /// <summary><c>host:port</c> with brackets around an IPv6 address, or a socket path when the text has a slash.</summary>
    public static (string? Host, int? Port, string? Path) Target(string text)
    {
        if (text.Contains('/', StringComparison.Ordinal))
        {
            return (null, null, text);
        }

        (string? host, int? port, _) = Listen(text, 1);
        return host is null ? throw new FormatException($"\"{text}\" is not a host and port") : (host, port, null);
    }

    public static SshConfigForward Forward(string keyword, IReadOnlyList<string> args, SshConfigOrigin origin)
    {
        bool remote = keyword == "remoteforward";
        bool dynamic = keyword == "dynamicforward";
        if (args.Count < 1 || (keyword == "localforward" && args.Count < 2))
        {
            throw new FormatException("an argument is missing");
        }

        if (args.Count > (dynamic ? 1 : 2))
        {
            throw new FormatException("there are extra arguments");
        }

        (string? address, int? port, string? path) = Listen(args[0], remote ? 0 : 1);
        if (dynamic && path is not null)
        {
            throw new FormatException("a dynamic forwarding listens on a port");
        }

        (string? host, int? hostPort, string? targetPath) = args.Count > 1 ? Target(args[1]) : default;
        return new SshConfigForward
        {
            ListenAddress = address,
            ListenPort = port,
            ListenPath = path,
            TargetHost = host,
            TargetPort = hostPort,
            TargetPath = targetPath,
            Origin = origin,
        };
    }

    /// <summary>The destinations of <c>PermitRemoteOpen</c>.</summary>
    public static ImmutableArray<string> PermitRemoteOpen(IReadOnlyList<string> args)
    {
        if (args.Count == 0)
        {
            throw new FormatException("an argument is missing");
        }

        foreach (string arg in args)
        {
            if (arg is "any" or "none")
            {
                if (args.Count != 1)
                {
                    throw new FormatException($"\"{arg}\" must be alone");
                }
            }
            else
            {
                int colon = arg.LastIndexOf(':');
                if (colon <= 0)
                {
                    throw new FormatException($"\"{arg}\" is not a host and port");
                }

                if (arg[(colon + 1)..] != "*")
                {
                    _ = Port(arg[(colon + 1)..]);
                }
            }
        }

        return [.. args];
    }

    /// <summary>The hops of a <c>ProxyJump</c>, each <c>[user@]host[:port]</c> or <c>ssh://[user@]host[:port]</c>.</summary>
    public static ImmutableArray<SshConfigJump> Jumps(string value) =>
        value.Equals("none", StringComparison.OrdinalIgnoreCase) ? [] : [.. value.Split(',').Select(Jump)];

    private static SshConfigJump Jump(string hop)
    {
        string text = hop.StartsWith("ssh://", StringComparison.Ordinal) ? hop[6..].TrimEnd('/') : hop;
        int at = text.LastIndexOf('@');
        string? user = at < 0 ? null : text[..at];
        string rest = text[(at + 1)..];
        string host;
        string port;
        if (rest.StartsWith('['))
        {
            int close = rest.IndexOf(']', StringComparison.Ordinal);
            if (close < 0 || (close + 1 < rest.Length && rest[close + 1] != ':'))
            {
                throw new FormatException($"\"{hop}\" has unmatched brackets");
            }

            host = rest[1..close];
            port = close + 1 < rest.Length ? rest[(close + 2)..] : string.Empty;
        }
        else
        {
            int colon = rest.IndexOf(':', StringComparison.Ordinal);
            host = colon < 0 ? rest : rest[..colon];
            port = colon < 0 ? string.Empty : rest[(colon + 1)..];
        }

        if (user is { Length: 0 } || host.Length == 0 || host.StartsWith('-') || user?.StartsWith('-') == true
            || host.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            throw new FormatException($"\"{hop}\" is not a jump host");
        }

        return new SshConfigJump(user, host, port.Length == 0 ? null : Port(port));
    }
}
