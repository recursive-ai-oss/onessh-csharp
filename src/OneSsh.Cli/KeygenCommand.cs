using System.Globalization;
using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Cli;

/// <summary><c>onessh keygen</c>: the certificate and revocation list modes of <c>ssh-keygen</c> (ssh-keygen(1)), with its
/// letters. It makes no keys.</summary>
internal static class KeygenCommand
{
    private const string Help = """
        usage: onessh keygen -s ca_key -I id -n principals [-h] [-V validity] [-z serial] [-O option] key.pub ...
               onessh keygen -L -f certificate
               onessh keygen -k -f krl [-u] [-s ca.pub] [-z version] [file ...]
               onessh keygen -Q [-l] -f krl [file ...]

        -s   sign the public keys with this private key; key.pub gets key-cert.pub beside it
             -I key id   -n principals, comma separated   -h a host certificate   -z serial number
             -V [from:]to, each always, forever, -1h, +52w, YYYYMMDD[HHMM[SS]][Z] or 0x seconds; default always:forever
             -O clear, permit-pty, no-port-forwarding, force-command=..., source-address=..., and the like
        -L   show the certificates in a file
        -k   make a revocation list, or with -u add to one. The files hold public keys and certificates, or lines
             serial: n[-m], id: name (both need -s ca.pub), key:, sha1:, sha256: public key, hash: SHA256:...
        -Q   say whether a list revokes the keys and certificates in the files (status 1 if any); -l shows the list

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        if (args is ["--help"] or [])
        {
            (args.Count == 0 ? Console.Error : Console.Out).Write(Help);
            return args.Count == 0 ? Program.Failed : 0;
        }

        var options = new List<string>();
        var files = new List<string>();
        var values = new Dictionary<char, string>();
        var flags = new HashSet<char>();
        var reader = new ArgumentReader(args, flags: "hLkQlu", valued: "sInVzOf");
        while (reader.TryRead(out Argument argument))
        {
            switch (argument.Letter)
            {
                case null:
                    files.Add(argument.Value!);
                    break;
                case 'O':
                    options.Add(argument.Value!);
                    break;
                case { } letter when argument.Value is { } value:
                    // As ssh-keygen, the first one given wins.
                    values.TryAdd(letter, value);
                    break;
                case { } letter:
                    flags.Add(letter);
                    break;
            }
        }

        char mode = flags.Contains('k') ? 'k' : flags.Contains('Q') ? 'Q' : flags.Contains('L') ? 'L' : values.ContainsKey('s') ? 's'
            : throw new UsageException("keygen needs one of -s, -L, -k and -Q.");
        string allowed = mode switch { 's' => "sInVzOh", 'L' => "Lf", 'k' => "kfusz", _ => "Qfl" };
        if (flags.Concat(values.Keys).Concat(options.Count > 0 ? "O" : "").FirstOrDefault(c => !allowed.Contains(c)) is var odd and not '\0')
        {
            throw new UsageException($"-{odd} does not go with -{mode}.");
        }

        string Needed(char letter) => values.TryGetValue(letter, out string? value)
            ? value
            : throw new UsageException($"-{mode} needs -{letter}.");

        switch (mode)
        {
            case 's':
                await SignAsync(Needed('s'), Needed('I'), Needed('n'), flags.Contains('h'), values.GetValueOrDefault('V'),
                    values.GetValueOrDefault('z'), options, files).ConfigureAwait(false);
                return 0;
            case 'L':
                if (files.Count > 0)
                {
                    throw new UsageException("-L takes its file with -f.");
                }

                return Show(Needed('f'));
            case 'k':
                RevocationCommand.Make(Needed('f'), flags.Contains('u'), values.GetValueOrDefault('s'),
                    values.TryGetValue('z', out string? version) ? Number(version, "a version number") : null, files);
                return 0;
            default:
                return RevocationCommand.Query(Needed('f'), flags.Contains('l'), files);
        }
    }

    private static ulong Number(string text, string what) =>
        ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ulong number)
            ? number
            : throw new UsageException($"\"{text}\" is not {what}.");

    private static async Task SignAsync(
        string caPath, string keyId, string principals, bool host, string? validity, string? serial, List<string> options, List<string> files)
    {
        if (files.Count == 0)
        {
            throw new UsageException("-s needs the public key files to sign.");
        }

        (DateTimeOffset? after, DateTimeOffset? before) = Validity(validity ?? "always:forever", DateTimeOffset.Now);
        ulong number = serial is null ? 0 : Number(serial, "a serial number");
        string[] names = principals.Split(',');
        if (names.Any(string.IsNullOrEmpty))
        {
            throw new UsageException("-n takes names separated by commas.");
        }

        (List<SshCertificateOption> critical, List<SshCertificateOption> extensions) = Options(options, host);

        // Every subject is read before the authority's key is opened.
        var subjects = files.Select(path =>
        {
            (SshPublicKey key, string comment) = ToolFiles.PublicKey(path);
            string stem = path.EndsWith(".pub", StringComparison.Ordinal) ? path[..^4] : path;
            string output = stem + "-cert.pub";

            // A certificate may be signed again; nothing else is written over.
            ToolFiles.RequireReplaceable(output, IsCertificate, "a certificate");

            return (key, comment, output);
        }).ToList();

        using ISigningKey ca = await OpenAsync(caPath).ConfigureAwait(false);
        foreach ((SshPublicKey key, string comment, string output) in subjects)
        {
            var builder = new SshCertificateBuilder(key, host ? SshCertificateType.Host : SshCertificateType.User)
            {
                KeyId = keyId,
                Serial = number,
                ValidAfter = after,
                ValidBefore = before,
                NeverExpires = before is null,
            };
            foreach (string name in names)
            {
                builder.Principals.Add(name);
            }

            foreach (SshCertificateOption option in critical)
            {
                builder.CriticalOptions.Add(option);
            }

            foreach (SshCertificateOption option in extensions)
            {
                builder.Extensions.Add(option);
            }

            SshCertificate certificate = await builder.SignAsync(ca).ConfigureAwait(false);
            ToolFiles.Replace(output, Encoding.UTF8.GetBytes(certificate.ToLine(comment) + "\n"), IsCertificate, "a certificate");
            Report.Note($"Signed {(host ? "host" : "user")} key {output}: id \"{keyId}\" serial {number}");
        }
    }

    private static bool IsCertificate(byte[] content)
    {
        foreach ((_, string text) in ToolFiles.Lines(content))
        {
            return ToolFiles.Parse(text) is { Certificate: not null };
        }

        return false;
    }

    private static async Task<ISigningKey> OpenAsync(string path)
    {
        byte[] content = ReadAuthorityKey(path);
        char[]? passphrase = null;
        try
        {
            try
            {
                return SshKeyFile.Read(content);
            }
            catch (PkcsPasswordException)
            {
                // Encrypted: asked for once, as ssh-keygen asks.
            }

            passphrase = (UserPrompts.Create()?.Passphrase is { } ask ? await ask(path, CancellationToken.None).ConfigureAwait(false) : null)
                ?? throw new UsageException($"{path} is encrypted, and no passphrase was given.");
            try
            {
                return SshKeyFile.Read(content, passphrase);
            }
            catch (PkcsPasswordException)
            {
                throw new IOException($"{path} did not open: the passphrase is wrong, or the file is damaged.");
            }
        }
        finally
        {
            Array.Clear(content);
            Array.Clear(passphrase ?? []);
        }
    }

    // As ssh-keygen does: whoever can read an authority's key can certify anyone. The mode is that of the file that is read.
    private static byte[] ReadAuthorityKey(string path)
    {
        const int MaxBytes = 64 * 1024;
        const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1);
        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(stream.SafeFileHandle) & Others) != 0)
        {
            throw new UnauthorizedAccessException($"{path} can be read or changed by others; chmod 600 {path}");
        }

        var buffer = new byte[MaxBytes + 1];
        try
        {
            int length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return length <= MaxBytes ? buffer[..length] : throw new IOException($"{path} is too large to be a private key.");
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    // ssh-keygen(1), "-O option". A user certificate starts with the five permissions; a host certificate has none.
    private static (List<SshCertificateOption> Critical, List<SshCertificateOption> Extensions) Options(List<string> options, bool host)
    {
        var critical = new List<SshCertificateOption>();
        var extensions = host ? [] : SshCertificateOption.StandardUserExtensions.ToList();
        string[] permissions = ["x11-forwarding", "agent-forwarding", "port-forwarding", "pty", "user-rc"];
        static string Standard(string permission) => permission == "x11-forwarding" ? "permit-X11-forwarding" : "permit-" + permission;

        void Add(List<SshCertificateOption> to, SshCertificateOption option)
        {
            to.RemoveAll(o => o.Name == option.Name);
            to.Add(option);
        }

        foreach (string option in options)
        {
            int equals = option.IndexOf('=', StringComparison.Ordinal);
            string name = equals < 0 ? option : option[..equals];
            string? value = equals < 0 ? null : option[(equals + 1)..];
            string lower = name.ToLowerInvariant();
            UsageException Bad() => new($"-O {option}: not an option of a certificate.");

            if (lower.StartsWith("critical:", StringComparison.Ordinal) || lower.StartsWith("extension:", StringComparison.Ordinal))
            {
                string custom = name[(name.IndexOf(':', StringComparison.Ordinal) + 1)..];
                Add(lower[0] == 'c' ? critical : extensions,
                    value is null ? SshCertificateOption.Flag(custom) : SshCertificateOption.WithText(custom, value));
            }
            else if (lower == "force-command")
            {
                Add(critical, SshCertificateOption.ForceCommand(value ?? throw Bad()));
            }
            else if (lower == "source-address")
            {
                Add(critical, SshCertificateOption.SourceAddress((value ?? throw Bad()).Split(',')));
            }
            else if (value is not null)
            {
                throw Bad();
            }
            else if (lower == "clear")
            {
                extensions.Clear();
            }
            else if (lower == "verify-required")
            {
                Add(critical, SshCertificateOption.VerifyRequired);
            }
            else if (lower == "no-touch-required")
            {
                Add(extensions, SshCertificateOption.NoTouchRequired);
            }
            else if (lower.StartsWith("permit-", StringComparison.Ordinal) && permissions.Contains(lower[7..]))
            {
                Add(extensions, SshCertificateOption.Flag(Standard(lower[7..])));
            }
            else if (lower.StartsWith("no-", StringComparison.Ordinal) && permissions.Contains(lower[3..]))
            {
                extensions.RemoveAll(o => o.Name == Standard(lower[3..]));
            }
            else
            {
                throw Bad();
            }
        }

        return (critical, extensions);
    }

    /// <summary>ssh-keygen(1), "-V validity_interval": <c>[from:]to</c>. Null is no start, or no end.</summary>
    internal static (DateTimeOffset? After, DateTimeOffset? Before) Validity(string text, DateTimeOffset now)
    {
        UsageException Bad() => new($"-V {text}: not a validity interval.");
        int colon = text.IndexOf(':', StringComparison.Ordinal);

        // With no start given it is a minute ago, on the minute, so that a clock a little behind still accepts it.
        DateTimeOffset? after = DateTimeOffset.FromUnixTimeSeconds((now.ToUnixTimeSeconds() / 60 - 1) * 60);
        if (colon >= 0)
        {
            after = text[..colon] == "always" ? null : Time(text[..colon], '-') ?? throw Bad();
        }

        string end = text[(colon + 1)..];
        DateTimeOffset? before = end == "forever" ? null : Time(end, '+') ?? throw Bad();
        return (after, before);

        DateTimeOffset? Time(string part, char sign)
        {
            try
            {
                if (part.Length > 1 && part[0] == sign)
                {
                    return Interval(part[1..]) is { } seconds ? now.AddSeconds(sign == '-' ? -seconds : seconds) : null;
                }

                if (part.StartsWith("0x", StringComparison.Ordinal))
                {
                    return long.TryParse(part.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out long epoch) && epoch >= 0
                        ? DateTimeOffset.FromUnixTimeSeconds(epoch)
                        : null;
                }

                bool utc = part.EndsWith('Z');
                return DateTime.TryParseExact(utc ? part[..^1] : part, ["yyyyMMdd", "yyyyMMddHHmm", "yyyyMMddHHmmss"],
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime date)
                        ? new DateTimeOffset(date, utc ? TimeSpan.Zero : TimeZoneInfo.Local.GetUtcOffset(date))
                        : null;
            }
            catch (ArgumentOutOfRangeException)
            {
                return null;
            }
        }

        // sshd_config(5), TIME FORMATS: numbers with s, m, h, d or w, added up; none is seconds.
        static long? Interval(string part)
        {
            long total = 0;
            for (int i = 0; i < part.Length;)
            {
                long number = 0;
                int start = i;
                while (i < part.Length && char.IsAsciiDigit(part[i]) && number <= int.MaxValue)
                {
                    number = number * 10 + (part[i++] - '0');
                }

                long unit = i == part.Length ? 1 : char.ToLowerInvariant(part[i++]) switch
                {
                    's' => 1,
                    'm' => 60,
                    'h' => 3600,
                    'd' => 86400,
                    'w' => 604800,
                    _ => 0,
                };
                if (i - start == 0 || !char.IsAsciiDigit(part[start]) || unit == 0 || number > int.MaxValue
                    || (total += number * unit) > int.MaxValue * 100L)
                {
                    return null;
                }
            }

            return part.Length > 0 ? total : null;
        }
    }

    // -L. Everything shown comes from the file, so it is made safe for a terminal.
    private static int Show(string path)
    {
        int status = 0;
        int shown = 0;
        foreach ((int line, string text) in ToolFiles.Lines(path))
        {
            SshCertificate certificate = ToolFiles.Parse(text)?.Certificate
                ?? throw new FormatException($"{path}:{line} is not a certificate.");
            shown++;
            var say = new StringBuilder();
            void Line(string value) => say.Append(Report.Clean(value)).Append('\n');

            Line($"{path}:");
            Line($"        Type: {certificate.TypeName} {(certificate.CertificateType == SshCertificateType.Host ? "host" : "user")} certificate");
            Line($"        Public key: {certificate.PublicKey.Fingerprint}");
            Line($"        Signing CA: {certificate.SignatureKey.TypeName} {certificate.SignatureKey.Fingerprint}");
            if (certificate.VerifySignature() != SshSignatureStatus.Valid)
            {
                Line("        Signature: DOES NOT VERIFY");
                status = Program.Failed;
            }

            Line($"        Key ID: \"{certificate.KeyId}\"");
            Line($"        Serial: {certificate.Serial}");
            Line($"        Valid: {Window(certificate)}");
            List(say, "Principals", certificate.Principals);
            List(say, "Critical Options", certificate.CriticalOptions.Select(Describe));
            List(say, "Extensions", certificate.Extensions.Select(Describe));
            Console.Out.Write(say.ToString());
        }

        return shown > 0 ? status : throw new FormatException($"{path} holds no certificate.");

        static void List(StringBuilder say, string name, IEnumerable<string> items)
        {
            string[] all = [.. items];
            say.Append(CultureInfo.InvariantCulture, $"        {name}: {(all.Length == 0 ? "(none)" : "")}\n");
            foreach (string item in all)
            {
                say.Append("                ").Append(Report.Clean(item)).Append('\n');
            }
        }

        static string Describe(SshCertificateOption option) =>
            option.Data.IsEmpty ? option.Name
            : option.TryReadText(out string? value) ? $"{option.Name} {value}"
            : $"{option.Name} ({option.Data.Length} bytes)";
    }

    // Local times, as ssh-keygen shows them; 0 and the largest number stand for no bound.
    private static string Window(SshCertificate certificate)
    {
        static string At(DateTimeOffset time) => time.ToLocalTime().ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);
        return (certificate.ValidAfterSeconds, certificate.ValidBeforeSeconds) switch
        {
            (0, ulong.MaxValue) => "forever",
            (0, _) => $"before {At(certificate.ValidBefore)}",
            (_, ulong.MaxValue) => $"after {At(certificate.ValidAfter)}",
            _ => $"from {At(certificate.ValidAfter)} to {At(certificate.ValidBefore)}",
        };
    }
}
