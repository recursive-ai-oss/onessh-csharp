using System.Buffers;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Server;

/// <summary>
/// One line of an <c>authorized_keys</c> file with its options turned into a narrowing (sshd(8) AUTHORIZED_KEYS FILE FORMAT).
/// Behaviour the man page leaves open was observed against OpenSSH 10.6 and is recorded in docs/server.md. A line that is not fully
/// understood grants nothing.
/// </summary>
internal sealed class AuthorizedKey
{
    public const int MaxLineLength = 16 * 1024;

    private static readonly string[] KeyTypePrefixes = ["ssh-", "ecdsa-sha2-", "sk-"];

    private static readonly SearchValues<char> Base64 =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    private AuthorizedKey(SshPublicKey key, Options options)
    {
        Key = key;
        IsCertificateAuthority = options.CertificateAuthority;
        Principals = options.Principals;
        From = options.From;
        NotAfter = options.NotAfter;
        VerifyRequired = options.VerifyRequired;
        NoTouchRequired = options.NoTouchRequired;
        Restriction = options.ToRestriction();
    }

    public SshPublicKey Key { get; }

    public bool IsCertificateAuthority { get; }

    /// <summary>The names of which a certificate must carry one, or null when the user name is the one.</summary>
    public ImmutableArray<string>? Principals { get; }

    public SshPatterns.AddressList? From { get; }

    public DateTimeOffset? NotAfter { get; }

    public bool VerifyRequired { get; }

    public bool NoTouchRequired { get; }

    public SshSessionPolicy Restriction { get; }

    /// <summary>The line's key and options, or null for a blank line, a comment, or anything not understood.</summary>
    public static AuthorizedKey? TryParse(string line, TimeZoneInfo localZone)
    {
        if (line.Length > MaxLineLength)
        {
            return null;
        }

        // What follows a NUL is not read, and only space and tab separate anything (observed against OpenSSH 10.6). A CR before
        // the line's end belongs to the end; anywhere else it is an ordinary character.
        int nul = line.IndexOf('\0', StringComparison.Ordinal);
        line = (nul < 0 ? line : line[..nul]).TrimStart([' ', '\t']).TrimEnd([' ', '\t', '\r']);
        if (line.Length == 0 || line[0] == '#')
        {
            return null;
        }

        var options = new Options();
        if (!KeyTypePrefixes.Any(prefix => line.StartsWith(prefix, StringComparison.Ordinal)))
        {
            int position = 0;
            if (!options.Parse(line, ref position, localZone))
            {
                return null;
            }

            line = line[position..].TrimStart([' ', '\t']);
        }

        // The options are read above; what is left is the key and its comment.
        if (!KeyTypePrefixes.Any(prefix => line.StartsWith(prefix, StringComparison.Ordinal))
            || KeyFields(line) is not { } fields
            || !SshPublicKey.TryParseAuthorizedKey(fields, out SshPublicKey? key) || key is null)
        {
            return null;
        }

        // principals= on a line that is not a certificate authority refuses the line (observed against OpenSSH 10.6).
        return options.Principals is not null && !options.CertificateAuthority ? null : new AuthorizedKey(key, options);
    }

    // The key type and its base64, with the comment left off, so that nothing in it is read as part of the key.
    private static string? KeyFields(string line)
    {
        int type = line.AsSpan().IndexOfAny(' ', '\t');
        if (type < 0)
        {
            return null;
        }

        ReadOnlySpan<char> rest = line.AsSpan(type).TrimStart([' ', '\t']);
        int end = rest.IndexOfAny(' ', '\t');
        ReadOnlySpan<char> blob = end < 0 ? rest : rest[..end];
        return blob.IsEmpty || blob.ContainsAnyExcept(Base64) ? null : string.Concat(line.AsSpan(0, type), " ", blob);
    }

    private sealed class Options
    {
        private bool _portForwarding = true;
        private bool _agentForwarding = true;
        private bool _x11Forwarding = true;
        private bool _pty = true;
        private string? _command;
        private List<SshForwardRule>? _permitOpen;
        private List<SshForwardRule>? _permitListen;
        private readonly Dictionary<string, string> _environment = new(StringComparer.Ordinal);

        public bool CertificateAuthority { get; private set; }

        public bool VerifyRequired { get; private set; }

        public bool NoTouchRequired { get; private set; }

        public ImmutableArray<string>? Principals { get; private set; }

        public SshPatterns.AddressList? From { get; private set; }

        public DateTimeOffset? NotAfter { get; private set; }

        // Reads "name" or name="value" items separated by commas, up to the first space outside quotes.
        public bool Parse(string line, ref int position, TimeZoneInfo localZone)
        {
            while (position < line.Length && line[position] is not (' ' or '\t'))
            {
                if (line[position] == ',')
                {
                    position++;
                    continue;
                }

                int start = position;
                while (position < line.Length && line[position] is not (',' or '=' or ' ' or '\t' or '"'))
                {
                    position++;
                }

                string name = line[start..position].ToLowerInvariant();
                string? value = null;
                if (position < line.Length && line[position] == '=')
                {
                    position++;
                    value = ReadQuoted(line, ref position);
                    if (value is null)
                    {
                        return false;
                    }
                }

                if (position < line.Length && line[position] is not (',' or ' ' or '\t'))
                {
                    return false;
                }

                if (!(value is null ? Flag(name) : Value(name, value, localZone)))
                {
                    return false;
                }
            }

            return true;
        }

        public SshSessionPolicy ToRestriction() => SshSessionPolicy.Unrestricted with
        {
            AllowPty = _pty,
            ForcedCommand = _command,
            AllowAgentForwarding = _agentForwarding,
            AllowX11Forwarding = _x11Forwarding,
            LocalForwarding = !_portForwarding ? [] : _permitOpen is { } open ? [.. open] : [new SshForwardRule("*", null)],
            RemoteForwarding = !_portForwarding ? [] : _permitListen is { } listen ? [.. listen] : [new SshForwardRule("*", null)],

            // A permitopen or permitlisten list also closes Unix socket forwarding in that direction, as sshd does.
            LocalStreamForwarding = !_portForwarding || _permitOpen is not null ? [] : ["*"],
            RemoteStreamForwarding = !_portForwarding || _permitListen is not null ? [] : ["*"],
            Environment = _environment.ToImmutableDictionary(StringComparer.Ordinal),
        };

        // Only \" is an escape; every other backslash is itself.
        private static string? ReadQuoted(string line, ref int position)
        {
            if (position >= line.Length || line[position] != '"')
            {
                return null;
            }

            var value = new StringBuilder();
            for (position++; position < line.Length; position++)
            {
                char c = line[position];
                if (c == '"')
                {
                    position++;
                    return value.ToString();
                }

                if (c == '\\' && position + 1 < line.Length && line[position + 1] == '"')
                {
                    c = line[++position];
                }

                value.Append(c);
            }

            return null;
        }

        // Flags apply in order, so "restrict,pty" grants a terminal and "pty,restrict" does not.
        private bool Flag(string name)
        {
            switch (name)
            {
                case "restrict":
                    _portForwarding = _agentForwarding = _x11Forwarding = _pty = false;
                    return true;
                case "port-forwarding":
                case "no-port-forwarding":
                    _portForwarding = name[0] != 'n';
                    return true;
                case "agent-forwarding":
                case "no-agent-forwarding":
                    _agentForwarding = name[0] != 'n';
                    return true;
                case "x11-forwarding":
                case "no-x11-forwarding":
                    _x11Forwarding = name[0] != 'n';
                    return true;
                case "pty":
                case "no-pty":
                    _pty = name[0] != 'n';
                    return true;
                case "cert-authority":
                    CertificateAuthority = true;
                    return true;
                case "verify-required":
                    VerifyRequired = true;
                    return true;

                case "no-touch-required":
                    NoTouchRequired = true;
                    return true;

                // Nothing here runs a user rc file or uses a tunnel device.
                case "user-rc":
                case "no-user-rc":
                    return true;
                default:
                    return false;
            }
        }

        private bool Value(string name, string value, TimeZoneInfo localZone)
        {
            switch (name)
            {
                case "command":
                    if (_command is not null)
                    {
                        return false;
                    }

                    _command = value;
                    return true;
                case "from":
                    if (From is not null)
                    {
                        return false;
                    }

                    From = SshPatterns.AddressList.TryParse(value);
                    return From is not null;
                case "principals":
                    if (Principals is not null || value.Length == 0)
                    {
                        return false;
                    }

                    Principals = [.. value.Split(',')];
                    return true;
                case "expiry-time":
                    DateTimeOffset? time = ParseTime(value, localZone);
                    if (time is null)
                    {
                        return false;
                    }

                    NotAfter = NotAfter is null || time < NotAfter ? time : NotAfter;
                    return true;
                case "environment":
                    int equals = value.IndexOf('=', StringComparison.Ordinal);
                    if (equals <= 0)
                    {
                        return false;
                    }

                    _environment.TryAdd(value[..equals], value[(equals + 1)..]);
                    return true;
                case "permitopen":
                    return AddForward(_permitOpen ??= [], value, hostRequired: true);
                case "permitlisten":
                    return AddForward(_permitListen ??= [], value, hostRequired: false);
                case "tunnel":
                    return true;
                default:
                    return false;
            }
        }

        // "host:port", "[host]:port" or, for permitlisten, "port"; the port may be "*".
        private static bool AddForward(List<SshForwardRule> rules, string value, bool hostRequired)
        {
            int colon = value.LastIndexOf(':');
            if (colon < 0 && hostRequired)
            {
                return false;
            }

            string host = colon < 0 ? "*" : value[..colon];
            string portText = value[(colon + 1)..];
            if (host.StartsWith('['))
            {
                if (!host.EndsWith(']'))
                {
                    return false;
                }

                host = host[1..^1];
            }
            else if (host.Contains(':', StringComparison.Ordinal))
            {
                return false;
            }

            int? port = null;
            if (portText != "*")
            {
                if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int number) || number is < 1 or > 65535)
                {
                    return false;
                }

                port = number;
            }

            if (host.Length == 0)
            {
                return false;
            }

            // permitopen takes "*" or a literal host. A literal holding a wildcard names no host, so it grants nothing, but the
            // list it belongs to still restricts.
            if (!hostRequired || host == "*" || host.AsSpan().IndexOfAny('*', '?') < 0)
            {
                // A key's list only narrows: whether a name may resolve to a private address is the principal's rule to say.
                rules.Add(new SshForwardRule(host, port) { AllowNonPublicAddresses = hostRequired });
            }

            return true;
        }

        private static DateTimeOffset? ParseTime(string value, TimeZoneInfo localZone)
        {
            bool utc = value.EndsWith('Z');
            string digits = utc ? value[..^1] : value;
            string? format = digits.Length switch
            {
                8 => "yyyyMMdd",
                12 => "yyyyMMddHHmm",
                14 => "yyyyMMddHHmmss",
                _ => null,
            };
            if (format is null || !DateTime.TryParseExact(digits, format, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime time))
            {
                return null;
            }

            TimeSpan offset = utc ? TimeSpan.Zero : localZone.GetUtcOffset(time);
            long ticks = time.Ticks - offset.Ticks;
            return ticks < 0 || ticks > DateTime.MaxValue.Ticks ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }
}
