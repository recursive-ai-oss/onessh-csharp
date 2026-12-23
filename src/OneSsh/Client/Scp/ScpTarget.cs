using System.Linq;
using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Where a download goes. Calls come in the order of a well-formed transfer, with names already checked. Disposing
/// without <see cref="Commit"/> discards what was not finished.</summary>
internal interface IScpTarget : IDisposable
{
    void BeginDirectory(string name, int mode, ScpTimesRecord? times);

    void EndDirectory();

    Stream BeginFile(string name, int mode, ScpTimesRecord? times);

    Task EndFileAsync(CancellationToken cancellationToken);

    void Commit();
}

/// <summary>One file into a stream of the caller's.</summary>
internal sealed class ScpStreamTarget(Stream destination) : IScpTarget
{
    public void BeginDirectory(string name, int mode, ScpTimesRecord? times) => throw new SshScpException("A directory cannot be copied into a stream.");

    public void EndDirectory()
    {
    }

    public Stream BeginFile(string name, int mode, ScpTimesRecord? times) => destination;

    public Task EndFileAsync(CancellationToken cancellationToken) => destination.FlushAsync(cancellationToken);

    public void Commit()
    {
    }

    public void Dispose()
    {
    }
}

/// <summary>
/// A file or tree on disk. A file is written under a temporary name and renamed when it is whole; something that did not exist
/// before is built under a temporary name and renamed when the whole transfer has succeeded. A symbolic link below what the
/// caller named is never written through: it is refused.
/// </summary>
internal sealed class ScpFileTarget(string localPath, bool preserve) : IScpTarget
{
    private const int OwnerAll = 0x1C0;

    private readonly Stack<OpenDirectory> _directories = new();
    private FileStream? _file;
    private string? _temporary;
    private string? _final;
    private ScpTimesRecord? _times;

    // What waits for Commit: the single file, or the new tree.
    private (string Temporary, string Final)? _pendingFile;
    private (OpenDirectory Top, string Final)? _pendingTree;

    private sealed record OpenDirectory(string Path, int Mode, ScpTimesRecord? Times, bool Created, string? RenameTo);

    public void BeginDirectory(string name, int mode, ScpTimesRecord? times)
    {
        string path;
        string? renameTo = null;
        if (_directories.Count == 0)
        {
            string final = TopPath(name, directory: true);
            if (File.Exists(final))
            {
                throw new IOException($"{final} is a file, and a directory is to be written there.");
            }

            if (Directory.Exists(final))
            {
                path = final;
            }
            else
            {
                path = TemporaryBeside(final);
                renameTo = final;
            }
        }
        else
        {
            path = Path.Combine(_directories.Peek().Path, name);
            RefuseLink(path);
            if (File.Exists(path))
            {
                throw new IOException($"{path} is a file, and a directory is to be written there.");
            }
        }

        bool created = !Directory.Exists(path);
        if (created)
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(path);
            }
            else
            {
                // Writable while it is filled, whatever its mode is to be.
                Directory.CreateDirectory(path, (UnixFileMode)(mode | OwnerAll));
            }
        }

        _directories.Push(new(path, mode, times, created, renameTo));
    }

    public void EndDirectory()
    {
        OpenDirectory directory = _directories.Pop();
        if (directory.RenameTo is { } final)
        {
            _pendingTree = (directory, final);
        }
        else
        {
            Finish(directory, directory.Path);
        }
    }

    public Stream BeginFile(string name, int mode, ScpTimesRecord? times)
    {
        string final = _directories.Count == 0 ? TopPath(name, directory: false) : Path.Combine(_directories.Peek().Path, name);
        RefuseLink(final);
        if (Directory.Exists(final))
        {
            throw new IOException($"{final} is a directory, and a file is to be written there.");
        }

        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Options = FileOptions.Asynchronous };
        UnixFileMode? exact = null;
        if (!OperatingSystem.IsWindows())
        {
            // A file that exists keeps its mode unless the mode was asked for; a new one gets the server's, less the umask.
            // Only the permission bits of an old file carry over: its set-user-ID bit must not land on new content.
            exact = preserve ? (UnixFileMode)mode : File.Exists(final) ? File.GetUnixFileMode(final) & (UnixFileMode)0x1FF : null;
            options.UnixCreateMode = exact ?? (UnixFileMode)mode;
        }

        string temporary = TemporaryBeside(final);
        _file = new FileStream(temporary, options);
        _temporary = temporary;
        _final = final;
        _times = times;
        if (!OperatingSystem.IsWindows() && exact is { } bits)
        {
            File.SetUnixFileMode(_file.SafeFileHandle, bits);
        }

        return _file;
    }

    public async Task EndFileAsync(CancellationToken cancellationToken)
    {
        await _file!.FlushAsync(cancellationToken).ConfigureAwait(false);
        await _file.DisposeAsync().ConfigureAwait(false);
        _file = null;
        if (preserve && _times is { } times)
        {
            File.SetLastWriteTimeUtc(_temporary!, DateTime.UnixEpoch.AddSeconds(times.Modified));
            File.SetLastAccessTimeUtc(_temporary!, DateTime.UnixEpoch.AddSeconds(times.Accessed));
        }

        if (_directories.Count == 0)
        {
            _pendingFile = (_temporary!, _final!);
        }
        else
        {
            File.Move(_temporary!, _final!, overwrite: true);
        }

        _temporary = null;
    }

    public void Commit()
    {
        if (_pendingFile is var (temporary, final))
        {
            File.Move(temporary, final, overwrite: true);
            _pendingFile = null;
        }

        if (_pendingTree is var (top, to))
        {
            Directory.Move(top.Path, to);
            _pendingTree = null;
            Finish(top, to);
        }
    }

    public void Dispose()
    {
        try
        {
            _file?.Dispose();
            if (_temporary is not null)
            {
                File.Delete(_temporary);
            }

            if (_pendingFile is var (temporary, _))
            {
                File.Delete(temporary);
            }

            // The new tree, finished or not: it is at the bottom of the stack while being filled.
            string? tree = _pendingTree?.Top.Path ?? _directories.LastOrDefault(d => d.RenameTo is not null)?.Path;
            if (tree is not null)
            {
                Unlock(tree);
                Directory.Delete(tree, recursive: true);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Left under its temporary name; the failure that led here is the one to report.
        }
    }

    // A directory given a mode without write permission could not be emptied.
    private static void Unlock(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(directory, File.GetUnixFileMode(directory) | (UnixFileMode)OwnerAll);
        foreach (DirectoryInfo child in new DirectoryInfo(directory).EnumerateDirectories("*", new EnumerationOptions { AttributesToSkip = 0 }))
        {
            if (child.LinkTarget is null)
            {
                Unlock(child.FullName);
            }
        }
    }

    private void Finish(OpenDirectory directory, string path)
    {
        if (preserve && directory.Times is { } times)
        {
            Directory.SetLastWriteTimeUtc(path, DateTime.UnixEpoch.AddSeconds(times.Modified));
            Directory.SetLastAccessTimeUtc(path, DateTime.UnixEpoch.AddSeconds(times.Accessed));
        }

        if (OperatingSystem.IsWindows())
        {
            return;
        }

        if (preserve)
        {
            File.SetUnixFileMode(path, (UnixFileMode)directory.Mode);
        }
        else if (directory.Created && (directory.Mode & OwnerAll) != OwnerAll)
        {
            File.SetUnixFileMode(path, File.GetUnixFileMode(path) & ~(UnixFileMode)(OwnerAll & ~directory.Mode));
        }
    }

    /// <summary>Where the thing asked for goes: inside the local path when that is a directory, else at the local path.</summary>
    private string TopPath(string name, bool directory)
    {
        string path = Path.GetFullPath(localPath);
        if (Directory.Exists(path))
        {
            path = Path.Combine(path, name);
        }
        else
        {
            if (Path.EndsInDirectorySeparator(path))
            {
                if (!directory)
                {
                    throw new DirectoryNotFoundException($"There is no directory {localPath}.");
                }

                path = Path.TrimEndingDirectorySeparator(path);
            }

            if (!Directory.Exists(Path.GetDirectoryName(path)))
            {
                throw new DirectoryNotFoundException($"The directory to hold {localPath} does not exist.");
            }
        }

        RefuseLink(path);
        return path;
    }

    private static void RefuseLink(string path)
    {
        if (new FileInfo(path).LinkTarget is not null)
        {
            throw new IOException($"{path} is a symbolic link; a download does not write through or over one.");
        }
    }

    private static string TemporaryBeside(string path) => Path.Combine(Path.GetDirectoryName(path)!, $".onessh-{Guid.NewGuid():N}.part");
}
