using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Terminal.Unix;

/// <summary>The user this process runs as (getpwuid_r(3)).</summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed record UnixAccount(string Name, string Home, string Shell)
{
    public static unsafe UnixAccount Current()
    {
        // struct passwd: name first; macOS has three more members before the home directory and shell.
        int home = Libc.IsMac ? 48 : 32;
        byte* entry = stackalloc byte[128]; // More than either system's struct passwd.
        byte[] strings = new byte[64 * 1024];
        fixed (byte* buffer = strings)
        {
            byte* result;
            if (Libc.getpwuid_r(Libc.getuid(), entry, buffer, (nuint)strings.Length, &result) != 0 || result == null)
            {
                string fallback = Environment.GetEnvironmentVariable("HOME") ?? "/";
                return new(Environment.UserName, fallback, "/bin/sh");
            }

            return new(Text(entry, 0), Text(entry, home), Text(entry, home + 8) is { Length: > 0 } shell ? shell : "/bin/sh");
        }

        static string Text(byte* entry, int offset) => Marshal.PtrToStringUTF8(*(nint*)(entry + offset)) ?? "";
    }
}

/// <summary>
/// A child process in its own session (setsid(2)), on a pseudo-terminal or on pipes.
///
/// It is started with <c>posix_spawn</c>, never <c>fork</c>: only the calling thread exists in a forked child of a multithreaded
/// process, so no managed code may run there. The C library (Linux) or kernel (macOS) does all the child-side work.
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed unsafe partial class UnixProcess : ISshProcess
{
    private const short SetSignalDefaults = 0x4;
    private const short SetSignalMask = 0x8;
    private const short SetSidLinux = 0x80;
    private const short SetSidMac = 0x400;
    private const short CloseByDefaultMac = 0x4000;

    private const int ExitedNormally = 1;
    private const int Killed = 2;
    private const int Dumped = 3;

    // RFC 4254 §6.10 names. The numbers are the same on Linux and macOS except USR1 and USR2.
    private static readonly (string Name, int Linux, int Mac)[] Signals =
    [
        ("HUP", 1, 1), ("INT", 2, 2), ("QUIT", 3, 3), ("ILL", 4, 4), ("ABRT", 6, 6), ("FPE", 8, 8), ("KILL", 9, 9),
        ("SEGV", 11, 11), ("PIPE", 13, 13), ("ALRM", 14, 14), ("TERM", 15, 15), ("USR1", 10, 30), ("USR2", 12, 31),
    ];

    private readonly object _gate = new();
    private readonly TaskCompletionSource<SshProcessExit> _exit = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ManualResetEventSlim _reap = new();
    private readonly TimeSpan _grace;
    private readonly bool _killRemaining;
    private readonly int _pid;
    private UnixDescriptor? _master;
    private ReadPump? _outputPump;
    private ReadPump? _errorPump;
    private WritePump? _inputPump;
    private bool _reaped;
    private Task? _disposal;

    private UnixProcess(int pid, SshProcessBackendOptions options)
    {
        _pid = pid;
        _grace = options.HangupGracePeriod;
        _killRemaining = options.KillRemainingProcesses;
    }

    public int Id => _pid;

    public bool HasTerminal { get; private init; }

    public Stream StandardInput => _inputPump!.Stream;

    public Stream StandardOutput => _outputPump!.Stream;

    public Stream StandardError => _errorPump?.Stream ?? Stream.Null;

    public static UnixProcess Start(SshProcessRequest request, SshProcessBackendOptions options)
    {
        UnixAccount account = UnixAccount.Current();
        string shell = options.Shell ?? account.Shell;
        string directory = request.WorkingDirectory ?? options.WorkingDirectory
            ?? (Directory.Exists(account.Home) ? account.Home : "/");
        if (!Directory.Exists(directory))
        {
            throw new IOException($"The working directory '{directory}' does not exist.");
        }

        List<byte[]> environment = BuildEnvironment(request, options, account, shell);
        string name = Path.GetFileName(shell);

        // Without a command the shell is a login shell, told so by the '-' before its name (sh(1)).
        List<byte[]> arguments = request.Command is { } command
            ? [CString(name), CString("-c"), CString(command.Span)]
            : [CString("-" + name)];

        // The descriptors the parent keeps and the ones the child gets; whatever is left in either list is closed on failure.
        var parent = new List<int>(3);
        var child = new List<int>(3);
        string? terminalPath = null;
        try
        {
            if (request.Terminal is { } terminal)
            {
                terminalPath = OpenTerminal(terminal, parent, child);
            }
            else
            {
                int* ends = stackalloc int[2]; // Read end and write end.
                for (int stream = 0; stream < 3; stream++)
                {
                    OpenPipe(ends);
                    int childEnd = stream == 0 ? ends[0] : ends[1];
                    int parentEnd = stream == 0 ? ends[1] : ends[0];
                    parent.Add(parentEnd);
                    child.Add(childEnd);
                }
            }

            foreach (int fd in parent)
            {
                SetNonBlocking(fd);
            }

            int pid = Spawn(shell, arguments, environment, directory, terminalPath, child);
            var process = new UnixProcess(pid, options) { HasTerminal = terminalPath is not null };
            process.Run(parent, options.OutputDrainTimeout);
            parent.Clear();
            return process;
        }
        finally
        {
            foreach (int fd in parent)
            {
                _ = Libc.close(fd);
            }

            foreach (int fd in child)
            {
                _ = Libc.close(fd);
            }
        }
    }

    public bool Resize(SshTerminalSize size)
    {
        lock (_gate)
        {
            // A zero dimension is ignored (RFC 4254 §6.2). The kernel signals the foreground group itself.
            return HasTerminal && _disposal is null && size.Columns > 0 && size.Rows > 0 && SetSize(_master!.Fd, size);
        }
    }

    public bool Signal(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        int index = Array.FindIndex(Signals, s => s.Name == name);
        if (index < 0)
        {
            return false;
        }

        int number = Libc.IsMac ? Signals[index].Mac : Signals[index].Linux;
        lock (_gate)
        {
            if (_reaped || _disposal is not null)
            {
                return false;
            }

            int group = HasTerminal ? Libc.tcgetpgrp(_master!.Fd) : -1;

            // Never 0 or 1, which kill(2) would read as this process's own group or as every process.
            if (group > 1 && Libc.getsid(group) is var session && (session == _pid || session < 0) && Libc.kill(-group, number) == 0)
            {
                return true;
            }

            return Libc.kill(-_pid, number) == 0;
        }
    }

    public Task<SshProcessExit> WaitForExitAsync(CancellationToken cancellationToken = default) => _exit.Task.WaitAsync(cancellationToken);

    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            _disposal ??= Task.Run(Terminate);
            return new(_disposal);
        }
    }

    private static string OpenTerminal(PtyRequest request, List<int> parent, List<int> child)
    {
        int master = Libc.posix_openpt(Libc.O_RDWR | Libc.O_NOCTTY);
        if (master < 0)
        {
            throw Libc.Error("posix_openpt");
        }

        _ = Libc.IoctlNoArgument(master, Libc.FIOCLEX);
        parent.Add(MoveAboveStandard(master));
        master = parent[0];
        if (Libc.grantpt(master) != 0 || Libc.unlockpt(master) != 0)
        {
            throw Libc.Error("grantpt");
        }

        byte* buffer = stackalloc byte[256]; // Longer than any terminal device path.
        int error = Libc.ptsname_r(master, buffer, 256);
        if (error != 0)
        {
            throw Libc.Error("ptsname_r");
        }

        string path = Marshal.PtrToStringUTF8((nint)buffer)!;

        // Held open until the child has it, so the settings made now are the ones the child finds.
        int slave = Libc.open(path, Libc.O_RDWR | Libc.O_NOCTTY | Libc.O_CLOEXEC);
        if (slave < 0)
        {
            throw Libc.Error("open");
        }

        child.Add(MoveAboveStandard(slave));
        slave = child[0];

        Span<byte> settings = stackalloc byte[Termios.Size]; // Fixed size.
        if (!Termios.TryGet(slave, settings))
        {
            throw Libc.Error("tcgetattr");
        }

        IReadOnlyList<SshTerminalMode> modes = SshTerminalModes.Parse(request.Modes.Span);
        Span<byte> wanted = stackalloc byte[Termios.Size]; // Fixed size.
        settings.CopyTo(wanted);
        Termios.Apply(wanted, modes);
        if (!Termios.TrySet(slave, wanted))
        {
            // Newer glibc reports an error when a pseudo-terminal keeps its own character size or parity, which Linux does. Those
            // modes mean nothing without a serial line, so ask again without them.
            wanted.Clear();
            settings.CopyTo(wanted);
            Termios.Apply(wanted, modes.Where(m => m.OpCode is < 90 or > 93).ToList());
            if (!Termios.TrySet(slave, wanted))
            {
                throw Libc.Error("tcsetattr");
            }
        }

        var size = new SshTerminalSize(request.Columns, request.Rows, request.WidthPixels, request.HeightPixels);
        if (size.Columns == 0 || size.Rows == 0)
        {
            size = size with { Columns = 80, Rows = 24 };
        }

        _ = SetSize(master, size);
        return path;
    }

    private static bool SetSize(int fd, SshTerminalSize size)
    {
        var window = new Libc.WindowSize
        {
            Columns = (ushort)Math.Min(size.Columns, ushort.MaxValue),
            Rows = (ushort)Math.Min(size.Rows, ushort.MaxValue),
            WidthPixels = (ushort)Math.Min(size.WidthPixels, ushort.MaxValue),
            HeightPixels = (ushort)Math.Min(size.HeightPixels, ushort.MaxValue),
        };
        return Libc.Ioctl(fd, Libc.TIOCSWINSZ, &window) == 0;
    }

    private static void OpenPipe(int* ends)
    {
        if (Libc.pipe(ends) != 0)
        {
            throw Libc.Error("pipe");
        }

        for (int i = 0; i < 2; i++)
        {
            // macOS has no pipe2; the spawn below closes by default there, and other spawners see the flag at once.
            _ = Libc.IoctlNoArgument(ends[i], Libc.FIOCLEX);
            ends[i] = MoveAboveStandard(ends[i]);
        }
    }

    // A host that closed its own standard streams can be handed descriptors 0 to 2, which the child's redirections would overwrite.
    private static int MoveAboveStandard(int fd)
    {
        if (fd > 2)
        {
            return fd;
        }

        int moved = Libc.Fcntl(fd, Libc.F_DUPFD_CLOEXEC, 3);
        if (moved < 0)
        {
            throw Libc.Error("fcntl");
        }

        _ = Libc.close(fd);
        return moved;
    }

    private static void SetNonBlocking(int fd)
    {
        int flags = Libc.Fcntl(fd, Libc.F_GETFL, 0);
        if (flags < 0 || Libc.Fcntl(fd, Libc.F_SETFL, flags | Libc.O_NONBLOCK) != 0)
        {
            throw Libc.Error("fcntl");
        }
    }

    private static List<byte[]> BuildEnvironment(SshProcessRequest request, SshProcessBackendOptions options, UnixAccount account, string shell)
    {
        var variables = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach ((string key, string value) in options.BaseEnvironment ?? new Dictionary<string, string>
        {
            ["HOME"] = account.Home,
            ["USER"] = account.Name,
            ["LOGNAME"] = account.Name,
            ["SHELL"] = shell,
            ["PATH"] = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
        })
        {
            variables[key] = value;
        }

        foreach ((string key, string value) in request.Environment ?? new Dictionary<string, string>())
        {
            variables[key] = value;
        }

        // The terminal's type is the client's choice too: it does not replace a TERM the request's environment sets.
        if (request.Terminal is { Terminal.Length: > 0 } terminal && request.Environment?.ContainsKey("TERM") != true)
        {
            variables["TERM"] = terminal.Terminal;
        }

        foreach ((string key, string value) in request.ClientEnvironment ?? new Dictionary<string, string>())
        {
            variables.TryAdd(key, value);
        }

        var entries = new List<byte[]>(variables.Count);
        foreach ((string key, string value) in variables)
        {
            entries.Add(CString(key + "=" + value));
        }

        return entries;
    }

    private static byte[] CString(string text)
    {
        byte[] bytes = new byte[Encoding.UTF8.GetByteCount(text) + 1];
        Encoding.UTF8.GetBytes(text, bytes);
        return bytes;
    }

    private static byte[] CString(ReadOnlySpan<byte> text)
    {
        byte[] bytes = new byte[text.Length + 1];
        text.CopyTo(bytes);
        return bytes;
    }

    private static int Spawn(string shell, List<byte[]> arguments, List<byte[]> environment, string directory, string? terminalPath, List<int> child)
    {
        if (!Libc.HasExport("posix_spawn_file_actions_addchdir_np"))
        {
            throw new PlatformNotSupportedException("This C library cannot set a spawned process's directory (glibc 2.29 or newer is needed).");
        }

        // Both structures are opaque: a pointer on macOS, under 400 bytes in glibc and musl.
        const int StructureSize = 1024;
        byte* memory = (byte*)NativeMemory.AllocZeroed(2 * StructureSize);
        void* actions = memory;
        void* attributes = memory + StructureSize;
        var strings = new List<nint>(arguments.Count + environment.Count + 3);
        byte** vectors = null;
        bool haveActions = false;
        bool haveAttributes = false;
        try
        {
            byte* Copy(byte[] value)
            {
                byte* pointer = (byte*)NativeMemory.Alloc((nuint)value.Length);
                value.CopyTo(new Span<byte>(pointer, value.Length));
                strings.Add((nint)pointer);
                return pointer;
            }

            vectors = (byte**)NativeMemory.AllocZeroed((nuint)(arguments.Count + environment.Count + 2), (nuint)sizeof(byte*));
            byte** argv = vectors;
            byte** envp = vectors + arguments.Count + 1;
            for (int i = 0; i < arguments.Count; i++)
            {
                argv[i] = Copy(arguments[i]);
            }

            for (int i = 0; i < environment.Count; i++)
            {
                envp[i] = Copy(environment[i]);
            }

            Check("posix_spawn_file_actions_init", Libc.posix_spawn_file_actions_init(actions));
            haveActions = true;
            if (terminalPath is not null)
            {
                // The child leads a new session by now, so the first terminal it opens becomes its controlling terminal.
                Check("addopen", Libc.posix_spawn_file_actions_addopen(actions, 0, Copy(CString(terminalPath)), Libc.O_RDWR, 0));
                Check("adddup2", Libc.posix_spawn_file_actions_adddup2(actions, 0, 1));
                Check("adddup2", Libc.posix_spawn_file_actions_adddup2(actions, 0, 2));
            }
            else
            {
                for (int i = 0; i < 3; i++)
                {
                    Check("adddup2", Libc.posix_spawn_file_actions_adddup2(actions, child[i], i));
                }
            }

            Check("addchdir", Libc.posix_spawn_file_actions_addchdir_np(actions, Copy(CString(directory))));
            if (!Libc.IsMac)
            {
                CloseInheritedOnLinux(actions);
            }

            Check("posix_spawnattr_init", Libc.posix_spawnattr_init(attributes));
            haveAttributes = true;
            short flags = (short)(SetSignalDefaults | SetSignalMask
                | (Libc.IsMac ? SetSidMac | CloseByDefaultMac : SetSidLinux));
            Check("posix_spawnattr_setflags", Libc.posix_spawnattr_setflags(attributes, flags));

            // The runtime ignores SIGPIPE and catches others; the child starts with every signal at its default and none blocked.
            byte* set = stackalloc byte[128]; // sigset_t: 128 bytes in glibc and musl, 4 on macOS.
            _ = Libc.sigfillset(set);
            _ = Libc.sigdelset(set, Libc.SIGKILL);
            _ = Libc.sigdelset(set, Libc.IsMac ? Libc.SIGSTOP_MAC : Libc.SIGSTOP_LINUX);
            Check("posix_spawnattr_setsigdefault", Libc.posix_spawnattr_setsigdefault(attributes, set));
            _ = Libc.sigemptyset(set);
            Check("posix_spawnattr_setsigmask", Libc.posix_spawnattr_setsigmask(attributes, set));

            int pid;
            int error = Libc.posix_spawn(&pid, Copy(CString(shell)), actions, attributes, argv, envp);
            if (error != 0)
            {
                throw Libc.Error($"Starting '{shell}'", error);
            }

            return pid;
        }
        finally
        {
            if (haveActions)
            {
                _ = Libc.posix_spawn_file_actions_destroy(actions);
            }

            if (haveAttributes)
            {
                _ = Libc.posix_spawnattr_destroy(attributes);
            }

            foreach (nint pointer in strings)
            {
                NativeMemory.Free((void*)pointer);
            }

            NativeMemory.Free(vectors);
            NativeMemory.Free(memory);
        }
    }

    private static void CloseInheritedOnLinux(void* actions)
    {
        if (Libc.HasExport("posix_spawn_file_actions_addclosefrom_np"))
        {
            Check("addclosefrom", Libc.posix_spawn_file_actions_addclosefrom_np(actions, 3));
            return;
        }

        // Older C libraries: close what is open now. A descriptor opened without close-on-exec while we spawn can slip through.
        foreach (string entry in Directory.GetFileSystemEntries("/proc/self/fd"))
        {
            if (int.TryParse(Path.GetFileName(entry), NumberStyles.None, CultureInfo.InvariantCulture, out int fd) && fd > 2)
            {
                _ = Libc.posix_spawn_file_actions_addclose(actions, fd);
            }
        }
    }

    private static void Check(string call, int error)
    {
        if (error != 0)
        {
            throw Libc.Error(call, error);
        }
    }

    private void Run(List<int> parent, TimeSpan drain)
    {
        if (HasTerminal)
        {
            _master = new UnixDescriptor(parent[0]);
            _outputPump = new ReadPump(_master, drain);

            // Both pumps share the master. The output pump closes it, and is stopped after the input pump.
            _inputPump = new WritePump(new UnixDescriptor(parent[0], owned: false), closeAtEnd: false);
        }
        else
        {
            _inputPump = new WritePump(new UnixDescriptor(parent[0]), closeAtEnd: true);
            _outputPump = new ReadPump(new UnixDescriptor(parent[1]), drain);
            _errorPump = new ReadPump(new UnixDescriptor(parent[2]), drain);
        }

        new Thread(Wait, 128 * 1024) { IsBackground = true, Name = "OneSsh process wait" }.Start();
    }

    // Waits without reaping, so the process identifier, which is also its session and group, cannot be reused while this object may
    // still signal them. The process is reaped when disposed.
    private void Wait()
    {
        byte* info = stackalloc byte[256]; // Larger than siginfo_t on both systems.
        int result;
        while ((result = Libc.waitid(Libc.P_PID, (uint)_pid, info, Libc.WEXITED | Libc.WNOWAIT)) != 0
            && Marshal.GetLastPInvokeError() == Libc.EINTR)
        {
        }

        SshProcessExit exit = new(null, null, false);
        if (result == 0)
        {
            // si_code is at offset 8 on both; si_status at 24 on Linux, 20 on macOS.
            int code = *(int*)(info + 8);
            int status = *(int*)(info + (Libc.IsMac ? 20 : 24));
            exit = code switch
            {
                ExitedNormally => new((uint)status, null, false),
                Killed or Dumped => new(null, SignalName(status), code == Dumped),
                _ => exit,
            };
        }

        _outputPump!.ProcessExited();
        _errorPump?.ProcessExited();
        _exit.TrySetResult(exit);
        _reap.Wait();
        lock (_gate)
        {
            int status;
            _ = Libc.waitpid(_pid, &status, 0);
            _reaped = true;
        }

        _reap.Dispose();
    }

    private static string SignalName(int number)
    {
        int index = Array.FindIndex(Signals, s => (Libc.IsMac ? s.Mac : s.Linux) == number);
        return index >= 0 ? Signals[index].Name : string.Create(CultureInfo.InvariantCulture, $"SIG{number}@recursiveai.org");
    }

    /// <summary>Signals every process group in the child's session. False when there was none left.</summary>
    private bool SignalSession(int signal)
    {
        List<int> groups = SessionGroups();
        foreach (int group in groups)
        {
            _ = Libc.kill(-group, signal);
        }

        return groups.Count > 0;
    }

    // The process groups with a live member in the session the child leads. A group belongs to one session, so this reaches nothing
    // the child did not start.
    private List<int> SessionGroups()
    {
        var groups = new List<int>();
        if (_pid <= 1)
        {
            return groups;
        }

        foreach (int pid in ProcessIds())
        {
            if (pid > 1 && Libc.getsid(pid) == _pid && !IsZombie(pid) && Libc.getpgid(pid) is var group and > 1 && !groups.Contains(group))
            {
                groups.Add(group);
            }
        }

        return groups;
    }

    private static List<int> ProcessIds()
    {
        var ids = new List<int>();
        if (Libc.IsMac)
        {
            int[] buffer = new int[16 * 1024];
            fixed (int* pointer = buffer)
            {
                int count = Libc.proc_listallpids(pointer, buffer.Length * sizeof(int));
                for (int i = 0; i < Math.Min(count, buffer.Length); i++)
                {
                    ids.Add(buffer[i]);
                }
            }
        }
        else
        {
            foreach (string entry in Directory.EnumerateDirectories("/proc"))
            {
                if (int.TryParse(Path.GetFileName(entry), NumberStyles.None, CultureInfo.InvariantCulture, out int pid))
                {
                    ids.Add(pid);
                }
            }
        }

        return ids;
    }

    // macOS already refuses getsid for a zombie. Linux does not; its state follows the name in /proc/pid/stat (proc(5)).
    private static bool IsZombie(int pid)
    {
        if (Libc.IsMac)
        {
            return false;
        }

        try
        {
            string stat = File.ReadAllText(string.Create(CultureInfo.InvariantCulture, $"/proc/{pid}/stat"));
            int state = stat.LastIndexOf(')') + 2;
            return state < stat.Length && stat[state] is 'Z' or 'X';
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }
}

// Apart from the rest because an unsafe type cannot await.
internal sealed partial class UnixProcess
{
    private async Task Terminate()
    {
        // Stop the pumps before their descriptors close. Closing the master hangs up the terminal.
        _inputPump!.Stop();
        _outputPump!.Stop();
        _errorPump?.Stop();

        SignalSession(Libc.SIGHUP);
        SignalSession(Libc.SIGCONT);
        if (_killRemaining)
        {
            await WaitForSessionEnd(_grace).ConfigureAwait(false);

            // Repeated, because a process may fork between the listing and the kill.
            for (int attempt = 0; attempt < 20 && SignalSession(Libc.SIGKILL); attempt++)
            {
                await Task.Delay(10).ConfigureAwait(false);
            }

            // A killed process exits at once unless the kernel holds it in an uninterruptible wait; do not wait for that.
            await Task.WhenAny(_exit.Task, Task.Delay(TimeSpan.FromSeconds(1))).ConfigureAwait(false);
        }

        // If the process is still running the waiting thread reaps it when it ends.
        _reap.Set();
    }

    private async Task WaitForSessionEnd(TimeSpan grace)
    {
        long started = Environment.TickCount64;
        while (Environment.TickCount64 - started < grace.TotalMilliseconds)
        {
            if (_exit.Task.IsCompleted && SessionGroups().Count == 0)
            {
                return;
            }

            await Task.Delay(20).ConfigureAwait(false);
        }
    }
}
