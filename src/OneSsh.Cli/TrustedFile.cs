using System.Formats.Tar;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace RecursiveAI.OneSsh.Cli;

/// <summary>Whether only this user and root can change what a file holds, as <c>StrictModes</c> in sshd_config(5) asks of
/// <c>authorized_keys</c>. Linux and macOS.</summary>
internal static class TrustedFile
{
    private const long MaxBytes = 4 * 1024 * 1024;
    private const int MaxLinks = 40;

    private static int? _userId;

    /// <summary>The user this process runs as.</summary>
    public static int UserId => _userId ??= ProbeUserId();

    /// <summary>Null when the file and each directory above it, up to <paramref name="home"/> or else the root, belong to
    /// <paramref name="userId"/> or root and can be written by nobody else; otherwise what is wrong and how to fix it.</summary>
    /// <param name="path">The file.</param>
    /// <param name="home">The user's home directory, if there is one.</param>
    /// <param name="userId">The user to trust besides root.</param>
    /// <param name="resolved">The path with no symbolic links left in it: the one that was checked, and the one to read.</param>
    /// <param name="secret">The file is a private key: nobody but its owner may read it either.</param>
    /// <param name="maxBytes">The largest file accepted.</param>
    public static string? Problem(string path, string? home, int userId, out string resolved, bool secret = false, long maxBytes = MaxBytes)
    {
        resolved = Resolve(path);
        if (new FileInfo(resolved).Length > maxBytes)
        {
            return $"{resolved} is larger than {maxBytes} bytes.";
        }

        const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if (secret && !OperatingSystem.IsWindows() && (File.GetUnixFileMode(resolved) & Others) != 0)
        {
            return $"{resolved} can be read or changed by others; chmod 600 {resolved}";
        }

        string? top = string.IsNullOrEmpty(home) ? null : Path.TrimEndingDirectorySeparator(Resolve(home));
        for (string? current = resolved; current is not null; current = current == top ? null : Path.GetDirectoryName(current))
        {
            PosixTarEntry entry = Stat(current);
            if (entry.Uid != 0 && entry.Uid != userId)
            {
                return string.Create(
                    CultureInfo.InvariantCulture, $"{current} belongs to another user (uid {entry.Uid}); chown it to yourself or to root.");
            }

            if ((entry.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            {
                return $"{current} can be written by others; chmod go-w {current}";
            }
        }

        return null;
    }

    private static string Resolve(string path)
    {
        var rest = new Stack<string>(Path.GetFullPath(path).Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse());
        string current = "/";
        int links = 0;
        while (rest.TryPop(out string? part))
        {
            if (part is "." or "..")
            {
                current = part == "." ? current : Path.GetDirectoryName(current) ?? "/";
                continue;
            }

            string next = Path.Combine(current, part);
            if (new FileInfo(next).LinkTarget is not { } target)
            {
                current = next;
                continue;
            }

            if (++links > MaxLinks)
            {
                throw new IOException($"{path} has too many symbolic links.");
            }

            current = Path.IsPathRooted(target) ? "/" : current;
            foreach (string step in target.Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                rest.Push(step);
            }
        }

        return current;
    }

    // The base class library reports a file's owner only through the tar writer, which stats it as it stores it.
    private static PosixTarEntry Stat(string path)
    {
        // The writer stores the content too, which may be a private key: one buffer, large enough not to grow, wiped after.
        var buffer = new byte[(Directory.Exists(path) ? 0 : new FileInfo(path).Length) + 4096];
        using var archive = new MemoryStream(buffer);
        using (var writer = new TarWriter(archive, TarEntryFormat.Gnu, leaveOpen: true))
        {
            writer.WriteEntry(path, "file");
        }

        archive.Position = 0;
        using var reader = new TarReader(archive);
        var entry = (PosixTarEntry)reader.GetNextEntry()!;
        CryptographicOperations.ZeroMemory(buffer);
        return entry;
    }

    // A file we create belongs to us.
    private static int ProbeUserId()
    {
        string probe = Path.GetTempFileName();
        try
        {
            return Stat(probe).Uid;
        }
        finally
        {
            File.Delete(probe);
        }
    }
}
