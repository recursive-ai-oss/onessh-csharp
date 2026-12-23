namespace RecursiveAI.OneSsh.Client;

/// <summary>How far a file transfer has got.</summary>
/// <param name="Path">The file, from the name of what is being copied, with <c>/</c> between names. It holds no control
/// characters; it can hold Unicode format characters, such as those that reorder text, so escape them before showing a name the
/// server chose.</param>
/// <param name="TransferredBytes">Bytes of this file moved so far.</param>
/// <param name="Length">The file's length in bytes.</param>
public readonly record struct ScpProgress(string Path, long TransferredBytes, long Length);

/// <summary>Options of a file transfer with the classic scp protocol.</summary>
/// <remarks>The limits bound what a server can make a download write, and what a tree being uploaded can hold.</remarks>
public sealed record ScpOptions
{
    /// <summary>Copy a directory and everything in it. Off by default: a directory is then refused in both directions.</summary>
    public bool Recursive { get; init; }

    /// <summary>Carry modification and access times (whole seconds) and apply the permission bits exactly, also to files and
    /// directories that already exist, as <c>scp -p</c> does. Off by default.</summary>
    public bool Preserve { get; init; }

    /// <summary>On an upload, the remote path must be an existing directory, as <c>scp</c> requires when it copies several
    /// files to one place. Without it, a second file copied to a path that was not a directory replaces the first.
    /// Default false.</summary>
    public bool TargetIsDirectory { get; init; }

    /// <summary>The permission bits of a file uploaded from a stream; default read and write for the owner, read for others. A
    /// server applies its umask, and keeps the mode of a file that exists unless <see cref="Preserve"/> is set.</summary>
    public UnixFileMode StreamMode { get; init; } = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    /// <summary>Told of progress after each block of a file, and once for an empty file.</summary>
    public IProgress<ScpProgress>? Progress { get; init; }

    /// <summary>The most file data one transfer moves, in bytes, over all its files. Default 64 GiB.</summary>
    public long MaxBytes { get; init; } = 64L * 1024 * 1024 * 1024;

    /// <summary>The most files and directories in one transfer. Default 100,000.</summary>
    public int MaxEntries { get; init; } = 100_000;

    /// <summary>The most directories inside one another. Default 64.</summary>
    public int MaxDepth { get; init; } = 64;
}
