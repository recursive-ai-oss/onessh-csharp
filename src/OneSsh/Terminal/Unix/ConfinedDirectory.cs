using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneSsh.Terminal.Unix;

/// <summary>
/// An open directory in which single names are opened, made, renamed and removed relative to the directory itself (openat(2) and
/// its relatives), following no symbolic link. A tree that changes meanwhile cannot lead such a call elsewhere, as it could a call
/// that takes a whole path.
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed partial class ConfinedDirectory : IDisposable
{
    private const int ReadOnly = 0;
    private const int WriteOnly = 1;
    private const int NoSuchEntry = 2;
    private const int NotADirectoryError = 20;

    private static readonly (int NoFollow, int Directory) Flags = FlagsFor(Libc.IsMac, RuntimeInformation.ProcessArchitecture) ?? default;
    private static readonly int Create = Libc.IsMac ? 0x200 : 0x40;
    private static readonly int Exclusive = Libc.IsMac ? 0x800 : 0x80;
    private static readonly int RemoveDirectoryFlag = Libc.IsMac ? 0x80 : 0x200;
    private static readonly bool VariadicOnStack = Libc.IsMac && RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    private readonly SafeFileHandle _handle;

    /// <summary>True where the values of the open(2) flags are known.</summary>
    [SupportedOSPlatformGuard("linux")]
    [SupportedOSPlatformGuard("macos")]
    public static bool IsSupported =>
        (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) && FlagsFor(Libc.IsMac, RuntimeInformation.ProcessArchitecture) is not null;

    /// <summary>O_NOFOLLOW and O_DIRECTORY, which Linux numbers differently from one processor to another. Null for a processor
    /// not listed: a wrong value would silently follow links.</summary>
    internal static (int NoFollow, int Directory)? FlagsFor(bool mac, Architecture processor) => (mac, processor) switch
    {
        (true, Architecture.X64 or Architecture.Arm64) => (0x100, 0x100000),
        (false, Architecture.X64 or Architecture.X86) => (0x20000, 0x10000),
        (false, Architecture.Arm64 or Architecture.Arm or Architecture.Armv6) => (0x8000, 0x4000),
        _ => null,
    };

    private ConfinedDirectory(SafeFileHandle handle, string path)
    {
        _handle = handle;
        Path = path;
    }

    /// <summary>The name it was reached by. Only for listing: what a listing names is then opened relative to the directory.</summary>
    public string Path { get; private set; }

    public SafeFileHandle Handle => _handle;

    /// <summary>Opens the root, following links: the path is the operator's.</summary>
    public static ConfinedDirectory OpenRoot(string path)
    {
        if (!IsSupported)
        {
            throw new PlatformNotSupportedException("The open(2) flags of this processor are not known.");
        }

        int fd = Libc.open(path, ReadOnly | Flags.Directory | Libc.O_CLOEXEC);
        return fd < 0 ? throw Libc.Error("open") : new(new SafeFileHandle(fd, ownsHandle: true), path);
    }

    /// <summary>The directory of that name, or null when there is nothing of that name or it is not a directory.</summary>
    /// <exception cref="IOException">It is a symbolic link, or cannot be opened.</exception>
    public ConfinedDirectory? TryOpenDirectory(string name)
    {
        int fd = OpenAt(name, ReadOnly | Flags.Directory | Flags.NoFollow, 0);
        if (fd >= 0)
        {
            return new(new SafeFileHandle(fd, ownsHandle: true), System.IO.Path.Combine(Path, name));
        }

        // With O_DIRECTORY a link is "not a directory" too on some systems; opening it as a file tells the two apart.
        int error = Marshal.GetLastPInvokeError();
        if (error == NoSuchEntry)
        {
            return null;
        }

        if (error == NotADirectoryError)
        {
            using SafeFileHandle? file = TryOpenFile(name);
            return null;
        }

        throw Libc.Error("openat", error);
    }

    /// <summary>Opens what has that name for reading, without blocking on a pipe; null when there is nothing.</summary>
    /// <exception cref="IOException">It is a symbolic link, or cannot be opened.</exception>
    public SafeFileHandle? TryOpenFile(string name)
    {
        int fd = OpenAt(name, ReadOnly | Flags.NoFollow | Libc.O_NONBLOCK, 0);
        if (fd >= 0)
        {
            return new SafeFileHandle(fd, ownsHandle: true);
        }

        int error = Marshal.GetLastPInvokeError();
        return error == NoSuchEntry ? null : throw Libc.Error("openat", error);
    }

    /// <summary>Makes a file that must not exist yet, open for writing, with the mode less the umask.</summary>
    public SafeFileHandle CreateFile(string name, UnixFileMode mode)
    {
        int fd = OpenAt(name, WriteOnly | Create | Exclusive | Flags.NoFollow, (int)mode);
        return fd < 0 ? throw Libc.Error("openat") : new SafeFileHandle(fd, ownsHandle: true);
    }

    public ConfinedDirectory CreateDirectory(string name, UnixFileMode mode)
    {
        if (MkdirAt(_handle, name, (uint)mode) != 0)
        {
            throw Libc.Error("mkdirat");
        }

        return TryOpenDirectory(name) ?? throw new IOException("A directory just made is gone.");
    }

    /// <summary>Renames within this directory. A link of the new name is replaced, not followed.</summary>
    public void Rename(string from, string to)
    {
        if (RenameAt(_handle, from, _handle, to) != 0)
        {
            throw Libc.Error("renameat");
        }
    }

    public bool TryRemoveFile(string name) => UnlinkAt(_handle, name, 0) == 0;

    public bool TryRemoveDirectory(string name) => UnlinkAt(_handle, name, RemoveDirectoryFlag) == 0;

    public void Dispose() => _handle.Dispose();

    private int OpenAt(string name, int flags, int mode)
    {
        // One name, never a path: that is what keeps every call inside this directory.
        if (name.Length == 0 || name is ".." || name.Contains('/') || name.Contains('\0'))
        {
            throw new ArgumentException("Not a single name.", nameof(name));
        }

        flags |= Libc.O_CLOEXEC;
        return VariadicOnStack
            ? OpenAtStack(_handle, name, flags, 0, 0, 0, 0, 0, mode)
            : OpenAtRegisters(_handle, name, flags, mode);
    }

    [LibraryImport(Libc.Library, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int OpenAtRegisters(SafeFileHandle directory, string name, int flags, int mode);

    [LibraryImport(Libc.Library, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int OpenAtStack(SafeFileHandle directory, string name, int flags, nint r3, nint r4, nint r5, nint r6, nint r7, nint mode);

    [LibraryImport(Libc.Library, EntryPoint = "mkdirat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int MkdirAt(SafeFileHandle directory, string name, uint mode);

    [LibraryImport(Libc.Library, EntryPoint = "renameat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int RenameAt(SafeFileHandle fromDirectory, string from, SafeFileHandle toDirectory, string to);

    [LibraryImport(Libc.Library, EntryPoint = "unlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int UnlinkAt(SafeFileHandle directory, string name, int flags);
}
