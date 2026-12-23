using System.Diagnostics;
using System.Formats.Tar;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using RecursiveAI.OneSsh.Client.Configuration;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Reading and safe rewriting of a <c>known_hosts</c> file. A change is a whole new file renamed over the old one, so
/// a reader sees the old content or the new, never part of a line. Windows does not replace a file in one step, so there
/// our readers also wait for the writers' lock.</summary>
internal static class KnownHostsFile
{
    private const int MaxFileBytes = 64 * 1024 * 1024;
    private const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode OwnerDirectory = OwnerFile | UnixFileMode.UserExecute;
    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(10);

    /// <summary>The content, empty when there is no file.</summary>
    public static byte[] Read(string path)
    {
        // In the middle of a replacement Windows shows no file, which would read as a host nobody has seen, or refuses to
        // open it. So a file we have ever written (it has a lock file) is read under the lock.
        string? lockPath = OperatingSystem.IsWindows() ? LockPath(Resolve(path)) : null;
        long started = Stopwatch.GetTimestamp();
        while (true)
        {
            using FileStream? guard = lockPath is null ? null : LockForReading(lockPath);
            try
            {
                using FileStream stream = OpenShared(path);
                return ReadFrom(stream, 0);
            }
            catch (IOException e) when (guard is null && File.Exists(lockPath))
            {
                // There is a lock we do not hold: our first write began between the two steps, or the lock is not ours to
                // open. No content would read as a host nobody has seen, so when the file stays unreadable this is an error.
                if (Stopwatch.GetElapsedTime(started) >= LockTimeout)
                {
                    throw new IOException($"'{path}' cannot be read while '{lockPath}' cannot be locked.", e);
                }

                Thread.Sleep(10);
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
            {
                return [];
            }
        }
    }

    /// <summary>Replaces the content with what <paramref name="change"/> makes of it, or leaves it when that returns null.
    /// <paramref name="change"/> may run more than once.</summary>
    public static async Task UpdateAsync(string path, Func<byte[], byte[]?> change, CancellationToken cancellationToken)
    {
        // On Windows the full path of this name would be a real file.
        if (path == "/dev/null")
        {
            _ = change([]);
            return;
        }

        string target = await ResolveForWriteAsync(path, cancellationToken).ConfigureAwait(false);

        // UserKnownHostsFile /dev/null is common; renaming a file over a device would destroy it.
        if (!OperatingSystem.IsWindows() && target.StartsWith("/dev/", StringComparison.Ordinal))
        {
            _ = change([]);
            return;
        }

        string directory = Path.GetDirectoryName(target)!;
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
        }
        else
        {
            Directory.CreateDirectory(directory, OwnerDirectory);
        }

        await using FileStream writers = await LockAsync(LockPath(target), cancellationToken).ConfigureAwait(false);

        // ssh does not take our lock: it appends. So the file it may have appended to is kept open across the rename, and
        // whatever arrived there late is carried into the new file.
        byte[] late = [];
        for (int attempt = 0; attempt < 8; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            FileStream? old = null;
            try
            {
                try
                {
                    old = OpenShared(target);
                }
                catch (FileNotFoundException)
                {
                }

                byte[] content = old is null ? [] : ReadFrom(old, 0);
                byte[]? updated = late.Length > 0
                    ? [.. content, .. content.Length > 0 && content[^1] != (byte)'\n' ? "\n"u8 : default, .. late]
                    : change(content);
                if (updated is null)
                {
                    return;
                }

                if (!await ReplaceAsync(target, updated, old, content.Length, cancellationToken).ConfigureAwait(false))
                {
                    continue;
                }

                late = old is null ? [] : ReadFrom(old, content.Length);
                if (late.Length == 0)
                {
                    return;
                }
            }
            finally
            {
                old?.Dispose();
            }
        }

        throw new IOException($"'{path}' kept changing while it was being updated.");
    }

    private static string LockPath(string target) => target + ".lock";

    // The file a write goes to, found as the system finds it for a read: one name at a time, so that ".." in a link's target
    // climbs from where the link really is. A link is followed only when it is this user's or root's, so that nobody else can
    // choose the file; the kernel's own guard for shared directories does not see a link that is resolved here.
    private static async Task<string> ResolveForWriteAsync(string path, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsWindows())
        {
            return Resolve(path);
        }

        var rest = new Stack<string>(Path.GetFullPath(path).Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse());
        string target = "/";
        int links = 0;
        while (rest.TryPop(out string? name))
        {
            if (name is "." or "..")
            {
                target = name == "." ? target : Path.GetDirectoryName(target) ?? "/";
                continue;
            }

            string next = Path.Join(target, name);
            if (new FileInfo(next).LinkTarget is null)
            {
                target = next;
                continue;
            }

            // Owner and destination from one look at the link.
            (int owner, string destination) = ReadLink(next);
            if (owner != 0 && owner != await ConfigFileReader.UserIdAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new IOException($"'{next}' is a link that belongs to another user, so nothing is written through it.");
            }

            if (++links > 40)
            {
                throw new IOException($"'{path}' has too many symbolic links.");
            }

            target = destination.StartsWith('/') ? "/" : target;
            foreach (string step in destination.Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                rest.Push(step);
            }
        }

        return target;
    }

    // The base class library reports a file's owner only through the tar writer, which stats it as it stores it.
    [UnsupportedOSPlatform("windows")]
    private static (int Owner, string Target) ReadLink(string path)
    {
        using var archive = new MemoryStream();
        using (var writer = new TarWriter(archive, TarEntryFormat.Gnu, leaveOpen: true))
        {
            writer.WriteEntry(path, "link");
        }

        archive.Position = 0;
        using var reader = new TarReader(archive);
        var entry = (PosixTarEntry)reader.GetNextEntry()!;
        return entry.EntryType == TarEntryType.SymbolicLink
            ? (entry.Uid, entry.LinkName)
            : throw new IOException($"'{path}' changed while it was being looked at.");
    }

    // The file a write goes to: links are followed, so that they stay links.
    private static string Resolve(string path)
    {
        string target = Path.GetFullPath(path);
        var file = new FileInfo(target);
        return file.LinkTarget is null ? target // LinkTarget is set for a link whose target does not exist yet, too.
            : file.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? target;
    }

    // Null when there is no lock file, or it is not ours to open.
    private static FileStream? LockForReading(string path)
    {
        long started = Stopwatch.GetTimestamp();
        while (File.Exists(path))
        {
            try
            {
                return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
            }
            catch (UnauthorizedAccessException)
            {
                break;
            }
            catch (IOException e) when (e is not (FileNotFoundException or DirectoryNotFoundException or PathTooLongException)
                && Stopwatch.GetElapsedTime(started) < LockTimeout)
            {
                Thread.Sleep(10);
            }
        }

        return null;
    }

    // Another program that has the file open without sharing deletion (ssh, an editor, a virus scanner) makes Windows
    // refuse the replacement: sharing or lock violation, or ReplaceFile's two errors that leave both files as they were.
    private static bool IsHeld(IOException e) => OperatingSystem.IsWindows() && (e.HResult & 0xFFFF) is 32 or 33 or 1175 or 1176;

    private static async Task<bool> ReplaceAsync(string target, byte[] content, FileStream? old, int oldLength, CancellationToken cancellationToken)
    {
        string temporary = $"{target}.tmp-{RandomNumberGenerator.GetHexString(16, lowercase: true)}";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = OwnerFile;
        }

        try
        {
            using (var stream = new FileStream(temporary, options))
            {
                stream.Write(content);
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(stream.SafeFileHandle, old is null ? OwnerFile : File.GetUnixFileMode(old.SafeFileHandle));
                }

                stream.Flush(flushToDisk: true);
            }

            long started = Stopwatch.GetTimestamp();
            while (true)
            {
                // Someone else wrote since the content was read: start again from what is there now.
                if (old is null ? File.Exists(target) : old.Length != oldLength)
                {
                    return false;
                }

                try
                {
                    if (OperatingSystem.IsWindows() && old is not null)
                    {
                        File.Replace(temporary, target, destinationBackupFileName: null); // Keeps the access control list.
                    }
                    else
                    {
                        File.Move(temporary, target, overwrite: true);
                    }

                    return true;
                }
                catch (IOException e) when (IsHeld(e) && Stopwatch.GetElapsedTime(started) < LockTimeout)
                {
                    await Task.Delay(10, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static async Task<FileStream> LockAsync(string path, CancellationToken cancellationToken)
    {
        long started = Stopwatch.GetTimestamp();
        while (true)
        {
            // Never OpenOrCreate, which would make a file wherever a link left here points; CreateNew follows none.
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.ReadWrite, Share = FileShare.None };
            if (File.Exists(path))
            {
                options.Mode = FileMode.Open;
            }
            else if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = OwnerFile;
            }

            try
            {
                return new FileStream(path, options);
            }
            catch (IOException e) when (e is not (DirectoryNotFoundException or PathTooLongException)
                && Stopwatch.GetElapsedTime(started) < LockTimeout)
            {
                await Task.Delay(10, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static FileStream OpenShared(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 1);

    // Reads to the end rather than trusting the length, which devices do not report.
    private static byte[] ReadFrom(FileStream stream, int offset)
    {
        if (stream.CanSeek)
        {
            stream.Position = offset;
        }

        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int read;
        while ((read = stream.Read(chunk)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxFileBytes)
            {
                throw new IOException($"'{stream.Name}' is too large for a known_hosts file.");
            }
        }

        return buffer.ToArray();
    }
}
