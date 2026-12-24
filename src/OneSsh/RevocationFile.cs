using System.Buffers.Binary;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh;

/// <summary>A file of revoked keys, as <c>RevokedKeys</c> (sshd_config(5)) and <c>RevokedHostKeys</c> (ssh_config(5)) take them:
/// a key revocation list (PROTOCOL.krl) or public keys, one a line. It is opened for every look, read through again when it is
/// another file, has another length or other times, or was last read through <see cref="Reuse"/> ago, and parsed only when its
/// content has changed. A file that cannot be read or is not wholly understood is an error, never an empty list.</summary>
internal sealed class RevocationFile
{
    public const int MaxBytes = 32 * 1024 * 1024;

    /// <summary>How long a change can go unnoticed that leaves the file's identity, length and times as they were.</summary>
    public static readonly TimeSpan Reuse = TimeSpan.FromSeconds(1);

    private readonly SharedFile<Parsed> _file;

    public RevocationFile(string path, TimeProvider? time = null)
    {
        Path = path;
        _file = new(path, MaxBytes, content =>
        {
            try
            {
                return new(RevocationList.Parse(path, content), null);
            }
            catch (RevocationFileException e)
            {
                // Kept too, so that a bad list is not parsed again at every look.
                return new(null, e);
            }
        }, Reuse, time);
    }

    public string Path { get; }

    /// <summary>How often a content has been parsed.</summary>
    internal int Parses => _file.Parses;

    /// <summary>How often the file has been read through.</summary>
    internal int Comparisons => _file.Comparisons;

    /// <summary>The list as the file is now.</summary>
    /// <exception cref="RevocationFileException">The file cannot be read or is not wholly understood.</exception>
    public RevocationList Load()
    {
        try
        {
            Parsed parsed = _file.Load();
            return parsed.List ?? throw parsed.Error!;
        }
        catch (Exception e) when (e is (IOException and not RevocationFileException) or UnauthorizedAccessException or ArgumentException
            or NotSupportedException)
        {
            throw new RevocationFileException($"it cannot be read: {e.Message}", 0);
        }
    }

    private sealed record Parsed(RevocationList? List, RevocationFileException? Error);
}

/// <summary>Why a file of revoked keys cannot be used.</summary>
/// <param name="why">The reason.</param>
/// <param name="line">The line it is about, or 0.</param>
internal sealed class RevocationFileException(string why, int line) : IOException(why)
{
    public int Line { get; } = line;
}

/// <summary>The content of one such file.</summary>
internal sealed class RevocationList
{
    private readonly string _path;
    private readonly SshKrl? _krl;

    // Key blobs of a plain list, as Latin-1 strings, with the line each is on.
    private readonly Dictionary<string, int> _lines = new(StringComparer.Ordinal);

    private RevocationList(string path, SshKrl? krl)
    {
        _path = path;
        _krl = krl;
    }

    public static RevocationList Parse(string path, ReadOnlySpan<byte> content)
    {
        // PROTOCOL.krl: the magic of a key revocation list.
        if (content.StartsWith("SSHKRL\n\0"u8))
        {
            try
            {
                return new(path, SshKrl.Parse(content));
            }
            catch (SshParseException e)
            {
                throw new RevocationFileException($"it is not a key revocation list that can be read: {e.Message}", 0);
            }
        }

        var list = new RevocationList(path, null);
        int number = 0;
        foreach (string line in Encoding.UTF8.GetString(content).Split('\n'))
        {
            number++;
            ReadOnlySpan<char> text = line.AsSpan().Trim();
            if (!text.IsEmpty && text[0] != '#')
            {
                byte[] blob = Blob(text.ToString()) ?? throw new RevocationFileException("the line is not a public key", number);
                list._lines.TryAdd(Encoding.Latin1.GetString(blob), number);
            }
        }

        return list;
    }

    /// <summary>Where the key is revoked, or null. A certificate is revoked for itself, for the key in it and for the key of the
    /// authority that signed it. Its signature is for the caller to check.</summary>
    public string? Find(SshPublicKey key, SshCertificate? certificate)
    {
        // Public data throughout, so ordinary comparisons.
        if (_krl is not null)
        {
            bool revoked = _krl.Check(key) != SshRevocation.NotRevoked
                || (certificate is not null && _krl.Check(certificate) != SshRevocation.NotRevoked);
            return revoked ? _path : null;
        }

        return Line(key) ?? (certificate is null ? null : Line(certificate.PublicKey) ?? Line(certificate.SignatureKey));
    }

    private string? Line(SshPublicKey key) =>
        _lines.TryGetValue(Encoding.Latin1.GetString(key.Blob.Span), out int line) ? $"{_path}:{line}" : null;

    // "type base64 [comment]". The type need not be one we can use: the blob is all that is compared.
    private static byte[]? Blob(string line)
    {
        string[] fields = line.Split([' ', '\t'], 3, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 2)
        {
            return null;
        }

        byte[] blob = new byte[fields[1].Length];
        if (!Convert.TryFromBase64String(fields[1], blob, out int length) || length < 4)
        {
            return null;
        }

        // RFC 4253 section 6.6: a key blob starts with the name of its type.
        uint name = BinaryPrimitives.ReadUInt32BigEndian(blob);
        if (name > length - 4 || !string.Equals(Encoding.ASCII.GetString(blob, 4, (int)name), fields[0], StringComparison.Ordinal))
        {
            return null;
        }

        // A certificate in the list revokes the key in it.
        if (fields[0].Contains("-cert-", StringComparison.Ordinal))
        {
            return SshCertificate.TryParse(blob.AsSpan(0, length), out SshCertificate? certificate) ? certificate!.PublicKey.Blob.ToArray() : null;
        }

        return blob[..length];
    }
}
