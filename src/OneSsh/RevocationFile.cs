using System.Buffers.Binary;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh;

/// <summary>A file of revoked keys, as <c>RevokedKeys</c> (sshd_config(5)) and <c>RevokedHostKeys</c> (ssh_config(5)) take them:
/// a key revocation list (PROTOCOL.krl) or public keys, one a line. It is opened for every look, and read again only when it has
/// changed. A file that cannot be opened or is not wholly understood is an error, never an empty list.</summary>
internal sealed class RevocationFile(string path)
{
    public const int MaxBytes = 32 * 1024 * 1024;

    // A file changed this recently may change again within the same tick of the file system's clock, so it is read every time.
    private static readonly TimeSpan Settling = TimeSpan.FromSeconds(3);

    private readonly Lock _gate = new();
    private Loaded? _loaded;

    public string Path { get; } = path;

    /// <summary>How often the content has been read.</summary>
    internal int Reads { get; private set; }

    /// <summary>The list as the file is now.</summary>
    /// <exception cref="RevocationFileException">The file cannot be read or is not wholly understood.</exception>
    public RevocationList Load()
    {
        try
        {
            using SafeFileHandle handle = File.OpenHandle(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Stamp? stamp = StampOf(handle);
            lock (_gate)
            {
                if (_loaded is { } last && last.Stamp == stamp && stamp is { } now && DateTime.UtcNow - now.Written > Settling)
                {
                    return last.List ?? throw last.Error!;
                }

                _loaded = null;
                Reads++;
                try
                {
                    RevocationList list = Read(handle);
                    _loaded = new(stamp, list, null);
                    return list;
                }
                catch (RevocationFileException e)
                {
                    _loaded = new(stamp, null, e);
                    throw;
                }
            }
        }
        catch (Exception e) when (e is (IOException and not RevocationFileException) or UnauthorizedAccessException or ArgumentException
            or NotSupportedException)
        {
            throw new RevocationFileException($"it cannot be read: {e.Message}", 0);
        }
    }

    // Null for what has no length or times to compare, such as a pipe: that is read every time.
    private static Stamp? StampOf(SafeFileHandle handle)
    {
        try
        {
            return new(File.GetLastWriteTimeUtc(handle), File.GetCreationTimeUtc(handle), RandomAccess.GetLength(handle));
        }
        catch (Exception e) when (e is IOException or NotSupportedException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private RevocationList Read(SafeFileHandle handle)
    {
        // The stream owns a handle of its own kind; the caller still disposes this one.
        using var stream = new FileStream(handle, FileAccess.Read, bufferSize: 1);
        var content = new MemoryStream();
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = stream.Read(buffer)) > 0)
        {
            content.Write(buffer, 0, read);
            if (content.Length > MaxBytes)
            {
                throw new RevocationFileException("it is over 32 MiB", 0);
            }
        }

        return RevocationList.Parse(Path, content.GetBuffer().AsSpan(0, (int)content.Length));
    }

    private readonly record struct Stamp(DateTime Written, DateTime Created, long Length);

    private sealed record Loaded(Stamp? Stamp, RevocationList? List, RevocationFileException? Error);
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
