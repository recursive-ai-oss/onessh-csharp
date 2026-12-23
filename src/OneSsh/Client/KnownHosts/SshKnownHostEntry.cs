using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The marker at the start of a <c>known_hosts</c> line.</summary>
public enum SshKnownHostMarker
{
    /// <summary>No marker: the key is the host's own.</summary>
    None,

    /// <summary><c>@cert-authority</c>: the key signs host certificates.</summary>
    CertificateAuthority,

    /// <summary><c>@revoked</c>: the key must never be accepted.</summary>
    Revoked,
}

/// <summary>One usable line of a <c>known_hosts</c> file (sshd(8), SSH_KNOWN_HOSTS FILE FORMAT).</summary>
public sealed class SshKnownHostEntry
{
    private const string HashPrefix = "|1|";
    private readonly byte[] _keyBlob;

    private SshKnownHostEntry(string path, int lineNumber, SshKnownHostMarker marker, string hosts, string keyType, byte[] keyBlob)
    {
        Path = path;
        LineNumber = lineNumber;
        Marker = marker;
        Hosts = hosts;
        KeyType = keyType;
        _keyBlob = keyBlob;
    }

    /// <summary>The file the line is in.</summary>
    public string Path { get; }

    /// <summary>The line number, from 1.</summary>
    public int LineNumber { get; }

    /// <summary>The marker.</summary>
    public SshKnownHostMarker Marker { get; }

    /// <summary>The host field as written: a comma-separated pattern list, or one hashed name.</summary>
    public string Hosts { get; }

    /// <summary>The key type, which may be one this library cannot use.</summary>
    public string KeyType { get; }

    /// <summary>The public key blob.</summary>
    public ReadOnlyMemory<byte> KeyBlob => _keyBlob;

    /// <summary>True when the host name is stored hashed.</summary>
    public bool IsHashed => Hosts.StartsWith('|');

    /// <summary>True when the line is for this host and port. A port other than 22 matches entries written as <c>[host]:port</c>
    /// only; the fall back to the bare name that verification applies is not part of this.</summary>
    public bool Matches(string host, int port)
    {
        ArgumentNullException.ThrowIfNull(host);
        return MatchesName(KnownHostName.Format(host, port));
    }

    internal string Location => $"{Path}:{LineNumber}";

    /// <summary>True when the host field names one host only, without wildcards or negation.</summary>
    internal bool IsSingleName => IsHashed || Hosts.AsSpan().IndexOfAny(",*?!") < 0;

    internal bool HasPattern => !IsHashed && Hosts.AsSpan().IndexOfAny("*?!") >= 0;

    internal bool HasKey(ReadOnlyMemory<byte> blob) => blob.Span.SequenceEqual(_keyBlob);

    /// <param name="name">A lower-cased name in the form <see cref="KnownHostName.Format"/> gives.</param>
    internal bool MatchesName(string name)
    {
        if (IsHashed)
        {
            return MatchesHash(name);
        }

        // A negated pattern that matches rejects the whole line, whatever else matched.
        bool matched = false;
        foreach (Range range in Hosts.AsSpan().Split(','))
        {
            ReadOnlySpan<char> pattern = Hosts.AsSpan(range);
            bool negated = pattern.StartsWith("!");
            if (negated)
            {
                pattern = pattern[1..];
            }

            if (pattern.Length > 0 && KnownHostName.Glob(pattern, name, ignoreCase: true))
            {
                if (negated)
                {
                    return false;
                }

                matched = true;
            }
        }

        return matched;
    }

    [SuppressMessage("Security", "CA5350", Justification = "The known_hosts format fixes HMAC-SHA1; it hides host names and authenticates nothing.")]
    private bool MatchesHash(string name)
    {
        // "|1|base64 salt|base64 HMAC-SHA1(salt, name)". The format fixes SHA-1; it hides names and authenticates nothing.
        if (!Hosts.StartsWith(HashPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        string rest = Hosts[HashPrefix.Length..];
        int bar = rest.IndexOf('|', StringComparison.Ordinal);
        if (bar < 0)
        {
            return false;
        }

        Span<byte> salt = stackalloc byte[64]; // Fixed bound: a real salt is 20 bytes.
        Span<byte> expected = stackalloc byte[HMACSHA1.HashSizeInBytes]; // Fixed bound: 20 bytes.
        if (!Convert.TryFromBase64String(rest[..bar], salt, out int saltLength)
            || !Convert.TryFromBase64String(rest[(bar + 1)..], expected, out int hashLength)
            || hashLength != expected.Length)
        {
            return false;
        }

        Span<byte> actual = stackalloc byte[HMACSHA1.HashSizeInBytes]; // Fixed bound: 20 bytes.
        HMACSHA1.HashData(salt[..saltLength], Encoding.UTF8.GetBytes(name), actual);
        return actual.SequenceEqual(expected);
    }

    [SuppressMessage("Security", "CA5350", Justification = "The known_hosts format fixes HMAC-SHA1; it hides host names and authenticates nothing.")]
    internal static string HashName(string name)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(HMACSHA1.HashSizeInBytes);
        byte[] hash = HMACSHA1.HashData(salt, Encoding.UTF8.GetBytes(name));
        return $"{HashPrefix}{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hash)}";
    }

    /// <summary>Reads one line without its line end. Comments, blank lines and malformed lines give null, as they do for
    /// <c>ssh</c>.</summary>
    internal static SshKnownHostEntry? Parse(string path, int lineNumber, string line)
    {
        ReadOnlySpan<char> rest = line;
        ReadOnlySpan<char> first = NextField(ref rest);
        if (first.IsEmpty || first[0] == '#')
        {
            return null;
        }

        var marker = SshKnownHostMarker.None;
        if (first[0] == '@')
        {
            if (first.SequenceEqual("@cert-authority"))
            {
                marker = SshKnownHostMarker.CertificateAuthority;
            }
            else if (first.SequenceEqual("@revoked"))
            {
                marker = SshKnownHostMarker.Revoked;
            }
            else
            {
                return null;
            }

            first = NextField(ref rest);
        }

        ReadOnlySpan<char> type = NextField(ref rest);
        ReadOnlySpan<char> base64 = NextField(ref rest);
        if (first.IsEmpty || type.IsEmpty || base64.IsEmpty || !Base64.IsValid(base64))
        {
            return null;
        }

        string keyType = type.ToString();
        byte[] blob = Convert.FromBase64String(base64.ToString());
        return IsKey(keyType, blob) ? new SshKnownHostEntry(path, lineNumber, marker, first.ToString(), keyType, blob) : null;
    }

    // The blob must say it is of the type the line says. A key of a type this library knows must also parse; other types
    // are kept, because they still say the host has a key.
    private static bool IsKey(string type, byte[] blob)
    {
        try
        {
            var reader = new SshReader(blob, "known_hosts key");
            if (reader.ReadAscii() != type || type.Contains("-cert-", StringComparison.Ordinal) || !reader.HasData)
            {
                return false;
            }

            if (type is "ssh-rsa" or "ssh-ed25519" or "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384" or "ecdsa-sha2-nistp521"
                or "sk-ssh-ed25519@openssh.com" or "sk-ecdsa-sha2-nistp256@openssh.com")
            {
                _ = SshPublicKey.Parse(blob);
            }

            return true;
        }
        catch (SshParseException)
        {
            return false;
        }
    }

    private static ReadOnlySpan<char> NextField(scoped ref ReadOnlySpan<char> rest)
    {
        rest = rest.TrimStart(" \t");
        int end = rest.IndexOfAny(' ', '\t');
        ReadOnlySpan<char> field = end < 0 ? rest : rest[..end];
        rest = end < 0 ? default : rest[end..];
        return field;
    }
}
