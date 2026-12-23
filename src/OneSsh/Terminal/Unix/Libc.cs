using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RecursiveAI.OneSsh.Terminal.Unix;

/// <summary>
/// The C library calls and constants of the Unix backends (POSIX, and the Linux and macOS man pages). Constants and structure offsets
/// are those of each system's headers; Linux values are those of x64 and arm64.
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal static unsafe partial class Libc
{
    public const string Library = "onessh-libc";

    public const int O_RDWR = 2;
    public const int F_GETFL = 3;
    public const int F_SETFL = 4;
    public const short POLLIN = 1;
    public const short POLLOUT = 4;
    public const short POLLERR = 8;
    public const short POLLHUP = 0x10;
    public const short POLLNVAL = 0x20;
    public const int TCSANOW = 0;
    public const int WEXITED = 4;
    public const int P_PID = 1;
    public const int EINTR = 4;
    public const int EIO = 5;
    public const int ECHILD = 10;
    public const int SIGHUP = 1;
    public const int SIGKILL = 9;
    public const int SIGSTOP_LINUX = 19;
    public const int SIGSTOP_MAC = 17;

    public static readonly bool IsMac = OperatingSystem.IsMacOS();

    public static readonly int O_NOCTTY = IsMac ? 0x20000 : 0x100;
    public static readonly int O_CLOEXEC = IsMac ? 0x1000000 : 0x80000;
    public static readonly int O_NONBLOCK = IsMac ? 0x4 : 0x800;
    public static readonly int F_DUPFD_CLOEXEC = IsMac ? 67 : 1030;
    public static readonly int EAGAIN = IsMac ? 35 : 11;
    public static readonly int WNOWAIT = IsMac ? 0x20 : 0x1000000;
    public static readonly int SIGCONT = IsMac ? 19 : 18;
    public static readonly nuint FIOCLEX = IsMac ? 0x20006601u : 0x5451u;
    public static readonly nuint TIOCSWINSZ = IsMac ? 0x80087467u : 0x5414u;
    public static readonly nuint TIOCGWINSZ = IsMac ? 0x40087468u : 0x5413u;

    // Apple's arm64 calling convention passes variadic arguments on the stack, so a fixed signature would put them where the callee
    // does not look. Padding the eight argument registers puts the last parameter in the first stack slot.
    private static readonly bool VariadicOnStack = IsMac && RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    static Libc()
    {
        // The C library is already loaded; its name differs between systems ("libc.so.6", libSystem, musl).
        NativeLibrary.SetDllImportResolver(typeof(Libc).Assembly, static (string name, Assembly assembly, DllImportSearchPath? path) =>
            name == Library ? NativeLibrary.GetMainProgramHandle() : 0);
    }

    public static bool HasExport(string name) => NativeLibrary.TryGetExport(NativeLibrary.GetMainProgramHandle(), name, out _);

    public static IOException Error(string call) => Error(call, Marshal.GetLastPInvokeError());

    public static IOException Error(string call, int error) => new($"{call} failed: {Marshal.GetPInvokeErrorMessage(error)} (error {error}).");

    public static int Fcntl(int fd, int command, nint argument) =>
        VariadicOnStack ? FcntlStack(fd, command, 0, 0, 0, 0, 0, 0, argument) : FcntlRegisters(fd, command, argument);

    public static int Ioctl(int fd, nuint request, void* argument) =>
        VariadicOnStack ? IoctlStack(fd, request, 0, 0, 0, 0, 0, 0, argument) : IoctlRegisters(fd, request, argument);

    [LibraryImport(Library, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int FcntlRegisters(int fd, int command, nint argument);

    [LibraryImport(Library, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int FcntlStack(int fd, int command, nint r2, nint r3, nint r4, nint r5, nint r6, nint r7, nint argument);

    [LibraryImport(Library, EntryPoint = "ioctl", SetLastError = true)]
    private static partial int IoctlRegisters(int fd, nuint request, void* argument);

    [LibraryImport(Library, EntryPoint = "ioctl", SetLastError = true)]
    private static partial int IoctlStack(int fd, nuint request, nint r2, nint r3, nint r4, nint r5, nint r6, nint r7, void* argument);

    // With no variadic argument these two are safe to call directly.
    [LibraryImport(Library, EntryPoint = "ioctl", SetLastError = true)]
    public static partial int IoctlNoArgument(int fd, nuint request);

    [LibraryImport(Library, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int open(string path, int flags);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int posix_openpt(int flags);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int grantpt(int fd);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int unlockpt(int fd);

    [LibraryImport(Library)]
    public static partial int ptsname_r(int fd, byte* buffer, nuint length);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int pipe(int* fds);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int close(int fd);

    [LibraryImport(Library, SetLastError = true)]
    public static partial nint read(int fd, byte* buffer, nint count);

    [LibraryImport(Library, SetLastError = true)]
    public static partial nint write(int fd, byte* buffer, nint count);

    // nfds_t is unsigned long on Linux and unsigned int on macOS; a count of one is the same in both.
    [LibraryImport(Library, SetLastError = true)]
    public static partial int poll(PollFd* fds, nuint count, int timeout);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int isatty(int fd);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int tcgetattr(int fd, byte* termios);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int tcsetattr(int fd, int action, byte* termios);

    [LibraryImport(Library)]
    public static partial void cfmakeraw(byte* termios);

    [LibraryImport(Library)]
    public static partial nuint cfgetispeed(byte* termios);

    [LibraryImport(Library)]
    public static partial nuint cfgetospeed(byte* termios);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int cfsetispeed(byte* termios, nuint speed);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int cfsetospeed(byte* termios, nuint speed);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int tcgetpgrp(int fd);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int kill(int pid, int signal);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int getsid(int pid);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int getpgid(int pid);

    [LibraryImport(Library)]
    public static partial int proc_listallpids(int* buffer, int bytes);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int waitid(int type, uint id, byte* info, int options);

    [LibraryImport(Library, SetLastError = true)]
    public static partial int waitpid(int pid, int* status, int options);

    [LibraryImport(Library)]
    public static partial uint getuid();

    [LibraryImport(Library)]
    public static partial int getpwuid_r(uint uid, byte* passwd, byte* buffer, nuint length, byte** result);

    [LibraryImport(Library)]
    public static partial int sigemptyset(byte* set);

    [LibraryImport(Library)]
    public static partial int sigfillset(byte* set);

    [LibraryImport(Library)]
    public static partial int sigdelset(byte* set, int signal);

    [LibraryImport(Library)]
    public static partial int posix_spawn(int* pid, byte* path, void* actions, void* attributes, byte** argv, byte** envp);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_init(void* actions);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_destroy(void* actions);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_addopen(void* actions, int fd, byte* path, int flags, uint mode);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_adddup2(void* actions, int fd, int newFd);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_addclose(void* actions, int fd);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_addclosefrom_np(void* actions, int from);

    [LibraryImport(Library)]
    public static partial int posix_spawn_file_actions_addchdir_np(void* actions, byte* path);

    [LibraryImport(Library)]
    public static partial int posix_spawnattr_init(void* attributes);

    [LibraryImport(Library)]
    public static partial int posix_spawnattr_destroy(void* attributes);

    [LibraryImport(Library)]
    public static partial int posix_spawnattr_setflags(void* attributes, short flags);

    [LibraryImport(Library)]
    public static partial int posix_spawnattr_setsigdefault(void* attributes, byte* set);

    [LibraryImport(Library)]
    public static partial int posix_spawnattr_setsigmask(void* attributes, byte* set);

    [LibraryImport(Library, EntryPoint = "sigaction", SetLastError = true)]
    private static partial int sigaction_query(int signal, void* action, byte* current);

    // Whether the signal's disposition is SIG_IGN. Both systems put the handler first in struct sigaction.
    public static bool IsIgnored(PosixSignal signal)
    {
        // The same numbers on Linux and macOS.
        int number = signal switch
        {
            PosixSignal.SIGHUP => 1,
            PosixSignal.SIGINT => 2,
            PosixSignal.SIGQUIT => 3,
            PosixSignal.SIGTERM => 15,
            _ => 0,
        };
        byte* current = stackalloc byte[256]; // Fixed bound: struct sigaction is 16 bytes on macOS and 152 with glibc.
        return number != 0 && sigaction_query(number, null, current) == 0 && *(nint*)current == 1;
    }

    // Darwin's struct timeval.
    [StructLayout(LayoutKind.Sequential)]
    public struct TimeValue
    {
        public long Seconds;
        public int Microseconds;
    }

    [LibraryImport(Library, SetLastError = true)]
    public static partial int select(int count, int* read, int* write, int* error, TimeValue* timeout);

    [StructLayout(LayoutKind.Sequential)]
    public struct PollFd
    {
        public int Fd;
        public short Events;
        public short Returned;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WindowSize
    {
        public ushort Rows;
        public ushort Columns;
        public ushort WidthPixels;
        public ushort HeightPixels;
    }
}
