using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Where an expanded value goes, which decides what a host or user name may contain.</summary>
internal enum ConfigUse
{
    Text,
    Path,
    Pattern,
    Command,
}

/// <summary>What the tokens of ssh_config(5) TOKENS stand for at one moment.</summary>
internal sealed record ConfigTokens(
    SshConfigRequest Request, string HostName, int Port, string UserName, string HostKeyAlias, string JumpHost)
{
    public const string Standard = "%CdhijkLlnpru";
    // Observed against OpenSSH 10.6: LocalCommand takes these and none of the host key tokens.
    public const string Local = "%CdhijkLlnpruT";
    public const string KnownHosts = "%CdhijkLlnprufHIKt";
    public const string Proxy = "%hnpr";

    /// <summary>Expands <c>~</c>, <c>${NAME}</c> and <c>%x</c> in one pass, so nothing substituted is expanded again.</summary>
    /// <exception cref="FormatException">A token, variable or user is unknown, or a name may not go where it would.</exception>
    public string Expand(string text, string allowed, bool environment, bool tilde, ConfigUse use = ConfigUse.Text)
    {
        var result = new StringBuilder();
        int i = 0;
        if (tilde && text.StartsWith('~'))
        {
            int slash = text.IndexOf('/', StringComparison.Ordinal);
            string user = text[1..(slash < 0 ? text.Length : slash)];
            string home = user.Length == 0 ? Request.HomeDirectory
                : Request.UserHomeDirectory?.Invoke(user)
                    ?? (user == Request.LocalUserName ? Request.HomeDirectory : throw new FormatException($"there is no user \"{user}\""));
            result.Append(home.TrimEnd('/')).Append('/');
            i = slash < 0 ? text.Length : slash + 1;
        }

        for (; i < text.Length; i++)
        {
            char c = text[i];
            if (environment && c == '$' && i + 1 < text.Length && text[i + 1] == '{')
            {
                int close = text.IndexOf('}', i + 2);
                if (close < i + 3)
                {
                    throw new FormatException("\"${\" is not followed by a name and \"}\"");
                }

                string name = text[(i + 2)..close];
                result.Append(Request.Environment?.Invoke(name) ?? throw new FormatException($"the environment variable {name} is not set"));
                i = close;
            }
            else if (c == '%' && allowed.Length > 0)
            {
                if (i + 1 == text.Length || !allowed.Contains(text[i + 1], StringComparison.Ordinal))
                {
                    throw new FormatException(i + 1 == text.Length ? "\"%\" ends the value" : $"%{text[i + 1]} is not a token of this keyword");
                }

                result.Append(Token(text[++i], use));
            }
            else
            {
                result.Append(c);
            }
        }

        return result.ToString();
    }

    /// <summary>What the tokens known only at a later moment stand for. Their values are not names and are put in as they
    /// are.</summary>
    public IReadOnlyDictionary<char, string>? Late { get; init; }

    /// <summary>Whether the values are for Windows, whose shell and file names need more care.</summary>
    public bool Windows { get; init; } = OperatingSystem.IsWindows();

    private string Token(char token, ConfigUse use) => Late?.GetValueOrDefault(token) ?? token switch
    {
        // No tunnel device is ever opened.
        'T' => "NONE",
        '%' => "%",
        'h' => Safe(HostName, token, use),
        'n' => Safe(Request.Host, token, use),
        'k' => Safe(HostKeyAlias, token, use),
        'j' => Safe(JumpHost, token, use),
        'r' => Safe(UserName, token, use),
        'p' => Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
        'd' => Request.HomeDirectory,
        'u' => Request.LocalUserName,
        'i' => Request.LocalUserId ?? throw new FormatException("%i needs the local user's id, which was not given"),
        'l' => LocalHost(),
        'L' => LocalHost().Split('.')[0],
        'C' => Hash(),
        _ => throw new FormatException($"%{token} is not a token"),
    };

    private string LocalHost() => Request.LocalHostName ?? throw new FormatException("the file needs the local host's name, which was not given");

    [SuppressMessage("Security", "CA5350", Justification = "ssh_config fixes SHA-1 for %C; it names a file and authenticates nothing.")]
    private string Hash() => Convert.ToHexStringLower(SHA1.HashData(Encoding.UTF8.GetBytes(
        $"{LocalHost()}{HostName}{Port.ToString(System.Globalization.CultureInfo.InvariantCulture)}{UserName}{JumpHost}")));

    /// <summary>Refuses a name that may not be given to a command, by the rule for <c>%h</c> there.</summary>
    /// <exception cref="FormatException">It has such a character.</exception>
    public string ForCommand(string name, char token) => Safe(name, token, ConfigUse.Command);

    // Host and user names may come from an address nobody read. A shell gets only characters it has no use for (% is one to
    // cmd.exe), and a path gets no separators.
    private string Safe(string name, char token, ConfigUse use)
    {
        bool safe = use switch
        {
            // Windows may turn the letters of U+02B0 to U+02FF into quotes when a program reads its arguments in the ANSI code
            // page ("best fit").
            ConfigUse.Command => !name.StartsWith('-') && !(Windows && name.AsSpan().ContainsAnyInRange('\u02B0', '\u02FF'))
                && name.All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' || (token == 'r' ? c is '@' or '+' : c == ':' || (c == '%' && !Windows && IsZonedAddress(name)))),
            ConfigUse.Path or ConfigUse.Pattern => name is not ("." or "..")
                && !name.Contains('/', StringComparison.Ordinal)
                && !(Windows && ChangedByWindows(name))
                && (use != ConfigUse.Pattern || name.AsSpan().IndexOfAny('*', '?', '[') < 0),
            _ => true,
        };
        return safe ? name : throw new FormatException($"the name that %{token} stands for has characters that may not be used here");
    }

    // Windows takes "\" as a separator and ":" as a stream or drive, and drops dots and spaces at the end of a name, which
    // makes ".. " the parent directory. Only an IPv6 address needs its colons.
    private static bool ChangedByWindows(string name) =>
        name.Contains('\\', StringComparison.Ordinal)
        || name.TrimEnd(' ', '.').Length == 0 || name.TrimEnd(' ') == ".."
        || (name.Contains(':', StringComparison.Ordinal)
            && !(IPAddress.TryParse(name, out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetworkV6));

    // An IPv6 address with a zone, such as fe80::1%eth0: the one place "%" belongs in a host.
    private static bool IsZonedAddress(string name)
    {
        int percent = name.IndexOf('%', StringComparison.Ordinal);
        return percent >= 0 && percent + 1 < name.Length
            && name.AsSpan(percent + 1).IndexOfAny('%', ':') < 0
            && IPAddress.TryParse(name.AsSpan(0, percent), out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetworkV6;
    }

    /// <summary>The form a host name takes: an address is written in its usual form and names are lower case (observed against
    /// OpenSSH 10.6); a name with a colon or a "%" is kept.</summary>
    /// <exception cref="ArgumentException">As <see cref="HostAddress.Address"/>.</exception>
    public static string NormalizeHost(string host) =>
        HostAddress.Address(host) ?? (host.AsSpan().IndexOfAny(':', '%') >= 0 ? host : host.ToLowerInvariant());

    /// <summary>Refuses destination names that could act in a shell, a pattern or an option list. At least what ssh 10.6 refuses
    /// (observed), and for hosts also <c>[]*?/#,@!</c> and white space.</summary>
    public static void CheckDestination(SshConfigRequest request)
    {
        const string Shell = "'\"`$\\;&<>|(){}";
        string host = request.Host;
        if (host.Length == 0 || host[0] is '-' or '~' || host is "." or ".."
            || host.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c) || Shell.Contains(c, StringComparison.Ordinal) || "[]*?/#,@!".Contains(c, StringComparison.Ordinal)))
        {
            throw new ArgumentException("The host name has characters that are not allowed.", nameof(request));
        }

        // Refuses what only looks like a name: an address with a made-up scope.
        _ = HostAddress.Address(host);

        if (request.UserName is { } user && (user.Length == 0 || user[0] == '-' || user.Where((c, i) => c == '-' && i > 0 && char.IsWhiteSpace(user[i - 1])).Any()
            || user.Any(static c => char.IsControl(c) || Shell.Contains(c, StringComparison.Ordinal))))
        {
            throw new ArgumentException("The user name has characters that are not allowed.", nameof(request));
        }

        if (request.Port is < 1 or > 65535)
        {
            throw new ArgumentException("The port is not from 1 to 65535.", nameof(request));
        }
    }
}
