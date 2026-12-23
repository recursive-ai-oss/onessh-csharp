using System.Formats.Tar;
using System.Globalization;
using System.Linq;
using System.Text;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Reads one configuration file, applying ssh's ownership rule on Unix: the owner is this user or root, and nobody else
/// may write it.</summary>
internal static class ConfigFileReader
{
    private const int MaxBytes = 1024 * 1024;

    private static int? _userId;

    /// <summary>The text, or null when there is no such file.</summary>
    /// <exception cref="SshConfigurationException">The file may not be used.</exception>
    public static async Task<string?> ReadAsync(string path, bool checkPermissions, CancellationToken cancellationToken)
    {
        try
        {
            var file = new FileInfo(path);
            string target = file.LinkTarget is null ? path : file.ResolveLinkTarget(returnFinalTarget: true)!.FullName;
            var info = new FileInfo(target);
            if (!info.Exists)
            {
                return null;
            }

            if (FileSize.Of(info) > MaxBytes)
            {
                throw new SshConfigurationException("the file is over 1 MiB", path);
            }

            byte[] bytes;
            if (OperatingSystem.IsWindows() || OperatingSystem.IsBrowser())
            {
                bytes = await File.ReadAllBytesAsync(target, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                (PosixTarEntry entry, bytes) = await StatAndReadAsync(target, cancellationToken).ConfigureAwait(false);
                bool regular = entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile;
                if (checkPermissions
                    && ((entry.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0
                        || (entry.Uid != 0 && entry.Uid != await UserIdAsync(cancellationToken).ConfigureAwait(false))))
                {
                    throw new SshConfigurationException("bad owner or permissions: it must belong to you or root and only its owner may write it", path);
                }

                // /dev/null is an empty file; a pipe would block for ever.
                if (!regular && entry.EntryType != TarEntryType.CharacterDevice)
                {
                    throw new SshConfigurationException("not a file", path);
                }
            }

            return Encoding.UTF8.GetString(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new SshConfigurationException("the file cannot be read", path, innerException: ex);
        }
    }

    // The base class library reports a file's owner only through the tar writer, which stats it as it stores it.
    private static async Task<(PosixTarEntry Entry, byte[] Data)> StatAndReadAsync(string path, CancellationToken cancellationToken)
    {
        using var archive = new MemoryStream();
        var writer = new TarWriter(archive, TarEntryFormat.Gnu, leaveOpen: true);
        await using (writer.ConfigureAwait(false))
        {
            await writer.WriteEntryAsync(path, "file", cancellationToken).ConfigureAwait(false);
        }

        archive.Position = 0;
        var reader = new TarReader(archive);
        await using (reader.ConfigureAwait(false))
        {
            var entry = (PosixTarEntry)(await reader.GetNextEntryAsync(copyData: true, cancellationToken).ConfigureAwait(false))!;
            var data = new MemoryStream();
            if (entry.DataStream is { } stream)
            {
                await stream.CopyToAsync(data, cancellationToken).ConfigureAwait(false);
            }

            return (entry, data.ToArray());
        }
    }

    internal static async Task<int> UserIdAsync(CancellationToken cancellationToken)
    {
        if (_userId is { } known)
        {
            return known;
        }

        if (OperatingSystem.IsLinux() && File.Exists("/proc/self/status"))
        {
            // "Uid:" lists the real and then the effective user.
            string[] lines = await File.ReadAllLinesAsync("/proc/self/status", cancellationToken).ConfigureAwait(false);
            string uid = lines.First(static l => l.StartsWith("Uid:", StringComparison.Ordinal)).Split('\t', StringSplitOptions.RemoveEmptyEntries)[2];
            return (_userId = int.Parse(uid, CultureInfo.InvariantCulture)).Value;
        }

        // Elsewhere: a file we create belongs to us.
        string probe = Path.GetTempFileName();
        try
        {
            (PosixTarEntry entry, _) = await StatAndReadAsync(probe, cancellationToken).ConfigureAwait(false);
            return (_userId = entry.Uid).Value;
        }
        finally
        {
            File.Delete(probe);
        }
    }
}
