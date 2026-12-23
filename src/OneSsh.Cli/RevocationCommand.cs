using System.Globalization;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Cli;

/// <summary><c>onessh keygen -k</c> and <c>-Q</c>: key revocation lists (PROTOCOL.krl) made, added to, shown and asked
/// (ssh-keygen(1), "KEY REVOCATION LISTS").</summary>
internal static class RevocationCommand
{
    public static void Make(string path, bool update, string? caPath, ulong? version, List<string> files)
    {
        SshKrlBuilder builder;
        if (update)
        {
            builder = SshKrlBuilder.From(Load(path));
        }
        else
        {
            ToolFiles.RequireReplaceable(path, IsListOrEmpty, Kind);
            builder = new SshKrlBuilder();
        }

        if (version is { } given)
        {
            builder.Version = given;
        }

        SshPublicKey? ca = caPath is null ? null : ToolFiles.PublicKey(caPath).Key;

        // All of it, or nothing is written.
        foreach (string file in files)
        {
            foreach ((int line, string text) in ToolFiles.Lines(file))
            {
                Revoke(builder, ca, text, $"{file}:{line}");
            }
        }

        ToolFiles.Replace(path, builder.Build().Encoded.Span, IsListOrEmpty, Kind);
    }

    private const string Kind = "a revocation list";

    // Only a list, or an empty file, is written over: a key named by mistake stays.
    private static bool IsListOrEmpty(byte[] content) => content.Length == 0 || content.AsSpan().StartsWith("SSHKRL\n\0"u8);

    private static void Revoke(SshKrlBuilder builder, SshPublicKey? ca, string text, string where)
    {
        FormatException Bad(string what) => new($"{where}: {what}");
        int colon = text.IndexOf(':', StringComparison.Ordinal);
        string directive = colon < 0 ? "" : text[..colon].ToLowerInvariant();
        string rest = text[(colon + 1)..].Trim();
        SshPublicKey Key() => ToolFiles.Parse(rest)?.Key ?? throw Bad("no public key follows.");

        switch (directive)
        {
            case "serial":
            case "id":
                SshPublicKey authority = ca ?? throw Bad($"\"{directive}:\" needs -s with the authority's public key.");
                if (directive == "id")
                {
                    builder.RevokeKeyId(authority, rest.Length > 0 ? rest : throw Bad("no key ID follows."));
                }
                else
                {
                    int dash = rest.IndexOf('-', StringComparison.Ordinal);
                    ulong? first = Serial(dash < 0 ? rest : rest[..dash].Trim());
                    ulong? last = dash < 0 ? first : Serial(rest[(dash + 1)..].Trim());
                    if (first is not > 0 || last is null || last < first)
                    {
                        throw Bad("not a serial number or a range of them.");
                    }

                    builder.RevokeSerialRange(authority, first.Value, last.Value);
                }

                break;
            case "key":
                builder.RevokeKey(Key());
                break;
            case "sha1":
                builder.RevokeKeySha1(Key());
                break;
            case "sha256":
                builder.RevokeKeySha256(Key());
                break;
            case "hash":
                builder.RevokeSha256Fingerprint(Fingerprint(rest) ?? throw Bad("not a SHA256: fingerprint."));
                break;
            default:
                var parsed = ToolFiles.Parse(text) ?? throw Bad("not a public key, a certificate or a directive.");
                if (parsed.Certificate is { } certificate)
                {
                    builder.RevokeCertificate(certificate);
                }
                else
                {
                    builder.RevokeKey(parsed.Key);
                }

                break;
        }
    }

    // Decimal, 0x hexadecimal or, with a leading 0, octal.
    private static ulong? Serial(string text)
    {
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong hex) ? hex : null;
        }

        if (text.Length > 1 && text[0] == '0')
        {
            ulong octal = 0;
            foreach (char c in text)
            {
                if (c is < '0' or > '7' || octal > ulong.MaxValue >> 3)
                {
                    return null;
                }

                octal = (octal << 3) | (uint)(c - '0');
            }

            return octal;
        }

        return ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ulong number) ? number : null;
    }

    private static byte[]? Fingerprint(string text)
    {
        if (!text.StartsWith("SHA256:", StringComparison.Ordinal) || text.Length != 7 + 43)
        {
            return null;
        }

        byte[] hash = new byte[33];
        return Convert.TryFromBase64String(text[7..] + "=", hash, out int length) && length == 32 ? hash[..32] : null;
    }

    private static SshKrl Load(string path)
    {
        byte[] content = ToolFiles.Read(path);
        try
        {
            return SshKrl.Parse(content);
        }
        catch (SshParseException e)
        {
            throw new FormatException($"{path} is not a revocation list that can be read: {e.Message}", e);
        }
    }

    public static int Query(string path, bool list, List<string> files)
    {
        if (!list && files.Count == 0)
        {
            throw new UsageException("-Q needs keys or certificates to ask about, or -l to show the list.");
        }

        SshKrl krl = Load(path);
        if (list)
        {
            Console.Out.Write(Describe(krl));
        }

        int status = 0;
        foreach (string file in files)
        {
            int asked = 0;
            foreach ((int line, string text) in ToolFiles.Lines(file))
            {
                var parsed = ToolFiles.Parse(text) ?? throw new FormatException($"{file}:{line} is not a public key or a certificate.");
                bool revoked = (parsed.Certificate is { } certificate ? krl.Check(certificate) : krl.Check(parsed.Key))
                    != SshRevocation.NotRevoked;
                asked++;
                status |= revoked ? 1 : 0;
                string comment = parsed.Comment.Length > 0 ? $" ({parsed.Comment})" : "";
                Console.Out.Write(Report.Clean($"{file}{comment}: {(revoked ? "REVOKED" : "ok")}") + "\n");
            }

            if (asked == 0)
            {
                throw new FormatException($"{file} holds no public key or certificate.");
            }
        }

        return status;
    }

    // The entries in the form -k reads, as far as it has one.
    private static string Describe(SshKrl krl)
    {
        var say = new StringBuilder();
        void Line(string value) => say.Append(Report.Clean(value)).Append('\n');
        static string Key(ReadOnlyMemory<byte> blob) => SshPublicKey.TryParse(blob.Span, out SshPublicKey? key)
            ? $"{key!.TypeName} {Convert.ToBase64String(blob.Span)}"
            : $"(a key of another type) {Convert.ToBase64String(blob.Span)}";

        Line($"# KRL version {krl.Version}");
        Line($"# Generated at {DateTimeOffset.FromUnixTimeSeconds((long)Math.Min(krl.GeneratedDateSeconds, 253402300799)).ToLocalTime():yyyy-MM-ddTHH:mm:ss}");
        if (krl.Comment.Length > 0)
        {
            Line($"# {krl.Comment}");
        }

        foreach (SshKrlCertificateSection section in krl.CertificateSections)
        {
            Line(section.CaKey.IsEmpty ? "# Certificates of any authority" : $"# CA key {Key(section.CaKey)}");
            foreach (SshSerialRange range in section.Serials)
            {
                Line(range.First == range.Last ? $"serial: {range.First}" : $"serial: {range.First}-{range.Last}");
            }

            foreach (string id in section.KeyIds)
            {
                Line($"id: {id}");
            }
        }

        foreach (ReadOnlyMemory<byte> key in krl.ExplicitKeys)
        {
            Line($"key: {Key(key)}");
        }

        foreach (ReadOnlyMemory<byte> hash in krl.Sha256Fingerprints)
        {
            Line($"hash: SHA256:{Convert.ToBase64String(hash.Span).TrimEnd('=')}");
        }

        foreach (ReadOnlyMemory<byte> hash in krl.Sha1Fingerprints)
        {
            Line($"# SHA1 fingerprint: {Convert.ToHexStringLower(hash.Span)}");
        }

        return say.ToString();
    }
}
