using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace RecursiveAI.OneSsh.Terminal.Windows;

/// <summary>An anonymous pipe end. Reads look before they block, so they can always be stopped.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsPipe(nint handle) : IPolledHandle
{
    private nint _handle = handle;
    private int _empty;

    public int Read(Span<byte> buffer, int waitMilliseconds)
    {
        uint available;
        if (!Win32.PeekNamedPipe(_handle, null, 0, null, &available, null))
        {
            return -1;
        }

        if (available == 0)
        {
            // Anonymous pipes cannot be waited on. Yield while data is flowing, then sleep longer the longer it stays quiet.
            _empty = Math.Min(_empty + 1, 1000);
            if (_empty < 50)
            {
                Thread.Yield();
            }
            else
            {
                Thread.Sleep(_empty < 200 ? 1 : 15);
            }

            return 0;
        }

        _empty = 0;

        fixed (byte* pointer = buffer)
        {
            uint read;
            return Win32.ReadFile(_handle, pointer, Math.Min(available, (uint)buffer.Length), &read, null) ? (int)read : -1;
        }
    }

    // Blocks while the pipe is full. It returns when the other end closes, which ending the job or pseudoconsole brings about.
    public int Write(ReadOnlySpan<byte> data, int waitMilliseconds)
    {
        fixed (byte* pointer = data)
        {
            uint written;
            return Win32.WriteFile(_handle, pointer, (uint)data.Length, &written, null) ? (int)written : -1;
        }
    }

    public void Dispose()
    {
        nint handle = Interlocked.Exchange(ref _handle, 0);
        if (handle != 0)
        {
            _ = Win32.CloseHandle(handle);
        }
    }
}

/// <summary>A child process in a job object, on a pseudoconsole (ConPTY) or on pipes.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe partial class WindowsProcess : ISshProcess
{
    private readonly object _gate = new();
    private readonly TaskCompletionSource<SshProcessExit> _exit = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TimeSpan _grace;
    private readonly TimeSpan _drain;
    private readonly nint _process;
    private readonly nint _job;
    private nint _console;
    private Task? _consoleClosing;
    private ReadPump? _outputPump;
    private ReadPump? _errorPump;
    private WritePump? _inputPump;
    private bool _killRequested;
    private Task? _disposal;

    private WindowsProcess(nint process, nint job, nint console, int id, SshProcessBackendOptions options)
    {
        _process = process;
        _job = job;
        _console = console;
        Id = id;
        HasTerminal = console != 0;
        _grace = options.HangupGracePeriod;
        _drain = options.OutputDrainTimeout;
    }

    public int Id { get; }

    public bool HasTerminal { get; }

    public Stream StandardInput => _inputPump!.Stream;

    public Stream StandardOutput => _outputPump!.Stream;

    public Stream StandardError => _errorPump?.Stream ?? Stream.Null;

    public static WindowsProcess Start(SshProcessRequest request, SshProcessBackendOptions options)
    {
        string shell = options.Shell ?? Environment.GetEnvironmentVariable("ComSpec")
            ?? Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string commandLine = CommandLine(shell, request.Command);
        string directory = request.WorkingDirectory ?? options.WorkingDirectory
            ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string environment = EnvironmentBlock(request, options);

        // Ends of up to three pipes: the parent keeps ours, the child or pseudoconsole gets theirs.
        nint[] ours = new nint[3];
        nint[] theirs = new nint[3];
        nint console = 0;
        nint job = 0;
        void* attributes = null;
        Win32.ProcessInformation information = default;
        bool started = false;
        try
        {
            bool terminal = request.Terminal is not null;
            for (int i = 0; i < (terminal ? 2 : 3); i++)
            {
                nint read;
                nint write;
                if (!Win32.CreatePipe(&read, &write, null, 64 * 1024))
                {
                    throw Win32.Error("CreatePipe");
                }

                theirs[i] = i == 0 ? read : write;
                ours[i] = i == 0 ? write : read;
            }

            if (request.Terminal is { } pty)
            {
                var size = new SshTerminalSize(pty.Columns, pty.Rows);
                if (size.Columns == 0 || size.Rows == 0)
                {
                    size = new(80, 24);
                }

                int result = Win32.CreatePseudoConsole(Coordinates(size), theirs[0], theirs[1], 0, &console);
                if (result < 0)
                {
                    throw new IOException($"CreatePseudoConsole failed (0x{result:X8}).");
                }
            }

            nuint length = 0;
            _ = Win32.InitializeProcThreadAttributeList(null, 1, 0, &length);
            attributes = NativeMemory.AllocZeroed(length);
            if (!Win32.InitializeProcThreadAttributeList(attributes, 1, 0, &length))
            {
                NativeMemory.Free(attributes);
                attributes = null;
                throw Win32.Error("InitializeProcThreadAttributeList");
            }

            var startup = new Win32.StartupInfoEx { Size = (uint)sizeof(Win32.StartupInfoEx), AttributeList = attributes };

            // Always given, even when empty: otherwise a child of a process with redirected standard handles writes to those.
            startup.Flags = Win32.STARTF_USESTDHANDLES;
            nint* inherited = stackalloc nint[3]; // One per standard handle.
            uint flags = Win32.EXTENDED_STARTUPINFO_PRESENT | Win32.CREATE_UNICODE_ENVIRONMENT | Win32.CREATE_SUSPENDED;
            if (terminal)
            {
                if (!Win32.UpdateProcThreadAttribute(
                    attributes, 0, Win32.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, (void*)console, (nuint)sizeof(nint), null, null))
                {
                    throw Win32.Error("UpdateProcThreadAttribute");
                }
            }
            else
            {
                for (int i = 0; i < 3; i++)
                {
                    if (!Win32.SetHandleInformation(theirs[i], Win32.HANDLE_FLAG_INHERIT, Win32.HANDLE_FLAG_INHERIT))
                    {
                        throw Win32.Error("SetHandleInformation");
                    }

                    inherited[i] = theirs[i];
                }

                startup.StandardInput = theirs[0];
                startup.StandardOutput = theirs[1];
                startup.StandardError = theirs[2];
                flags |= Win32.CREATE_NO_WINDOW;

                // Only these three handles are inherited, whatever else is inheritable in this process.
                if (!Win32.UpdateProcThreadAttribute(
                    attributes, 0, Win32.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, (nuint)(3 * sizeof(nint)), null, null))
                {
                    throw Win32.Error("UpdateProcThreadAttribute");
                }
            }

            job = CreateKillingJob();
            char[] line = (commandLine + '\0').ToCharArray(); // CreateProcessW may write to it.
            fixed (char* linePointer = line)
            fixed (char* environmentPointer = environment)
            fixed (char* directoryPointer = directory)
            {
                if (!Win32.CreateProcess(
                    null, linePointer, null, null, !terminal, flags, environmentPointer, directoryPointer, &startup, &information))
                {
                    throw Win32.Error($"Starting '{shell}'");
                }
            }

            // Suspended until it is in the job, so that nothing it starts can be outside.
            if (!Win32.AssignProcessToJobObject(job, information.Process) || Win32.ResumeThread(information.Thread) == uint.MaxValue)
            {
                IOException error = Win32.Error("AssignProcessToJobObject");
                _ = Win32.TerminateProcess(information.Process, 1);
                throw error;
            }

            var process = new WindowsProcess(information.Process, job, console, (int)information.ProcessId, options);
            process.Run(ours);
            started = true;
            return process;
        }
        finally
        {
            foreach (nint handle in theirs)
            {
                Close(handle);
            }

            Close(information.Thread);
            if (attributes != null)
            {
                Win32.DeleteProcThreadAttributeList(attributes);
                NativeMemory.Free(attributes);
            }

            if (!started)
            {
                // Our ends first: closing a pseudoconsole can wait for its output to be read.
                foreach (nint handle in ours)
                {
                    Close(handle);
                }

                if (console != 0)
                {
                    Win32.ClosePseudoConsole(console);
                }

                Close(job);
                Close(information.Process);
            }
        }
    }

    public bool Resize(SshTerminalSize size)
    {
        lock (_gate)
        {
            return _console != 0 && _disposal is null && size.Columns > 0 && size.Rows > 0
                && Win32.ResizePseudoConsole(_console, Coordinates(size)) >= 0;
        }
    }

    public bool Signal(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        lock (_gate)
        {
            // Windows has no signals; only forced termination has a true equivalent.
            if (name != "KILL" || _disposal is not null || _exit.Task.IsCompleted)
            {
                return false;
            }

            _killRequested = true;
            return Win32.TerminateJobObject(_job, 1);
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

    private static void Close(nint handle)
    {
        if (handle != 0)
        {
            _ = Win32.CloseHandle(handle);
        }
    }

    private static Win32.Coordinates Coordinates(SshTerminalSize size) =>
        new() { X = (short)Math.Min(size.Columns, SshTerminalSize.MaxSide), Y = (short)Math.Min(size.Rows, SshTerminalSize.MaxSide) };

    private static nint CreateKillingJob()
    {
        nint job = Win32.CreateJobObject(null, null);
        if (job == 0)
        {
            throw Win32.Error("CreateJobObject");
        }

        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION: LimitFlags follows the two 64-bit time limits.
        int length = sizeof(nint) == 8 ? 144 : 112;
        byte* information = stackalloc byte[144]; // The larger of the two sizes.
        new Span<byte>(information, 144).Clear();
        *(uint*)(information + 16) = Win32.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!Win32.SetInformationJobObject(job, Win32.JobObjectExtendedLimitInformation, information, (uint)length))
        {
            IOException error = Win32.Error("SetInformationJobObject");
            _ = Win32.CloseHandle(job);
            throw error;
        }

        return job;
    }

    private static string CommandLine(string shell, ReadOnlyMemory<byte>? command)
    {
        string quoted = "\"" + shell + "\"";
        if (command is not { } bytes)
        {
            return quoted;
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes.Span);
        }
        catch (DecoderFallbackException e)
        {
            throw new ArgumentException("A command on Windows must be UTF-8.", nameof(command), e);
        }

        string name = Path.GetFileNameWithoutExtension(shell);
        if (name.Equals("cmd", StringComparison.OrdinalIgnoreCase))
        {
            // With /s, cmd strips exactly the outer quotes and leaves the command as written.
            return $"{quoted} /d /s /c \"{text}\"";
        }

        string option = name.Equals("powershell", StringComparison.OrdinalIgnoreCase) || name.Equals("pwsh", StringComparison.OrdinalIgnoreCase)
            ? "-Command"
            : "-c";
        return $"{quoted} {option} {QuoteArgument(text)}";
    }

    // The quoting the C runtime undoes: backslashes are literal except before a quote.
    private static string QuoteArgument(string argument)
    {
        var quoted = new StringBuilder("\"");
        int backslashes = 0;
        foreach (char c in argument)
        {
            if (c == '\\')
            {
                backslashes++;
                continue;
            }

            quoted.Append('\\', c == '"' ? (backslashes * 2) + 1 : backslashes).Append(c);
            backslashes = 0;
        }

        return quoted.Append('\\', backslashes * 2).Append('"').ToString();
    }

    private static string EnvironmentBlock(SshProcessRequest request, SshProcessBackendOptions options)
    {
        var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in options.BaseEnvironment ?? LogonEnvironment())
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

        var block = new StringBuilder();
        foreach ((string key, string value) in variables)
        {
            block.Append(key).Append('=').Append(value).Append('\0');
        }

        // The block ends with an empty string; the marshalled string adds the last terminator.
        return block.Append('\0').ToString();
    }

    private static Dictionary<string, string> LogonEnvironment()
    {
        nint token;
        if (!Win32.OpenProcessToken(Win32.GetCurrentProcess(), Win32.TOKEN_QUERY | Win32.TOKEN_DUPLICATE, &token))
        {
            throw Win32.Error("OpenProcessToken");
        }

        char* block = null;
        try
        {
            if (!Win32.CreateEnvironmentBlock(&block, token, false))
            {
                throw Win32.Error("CreateEnvironmentBlock");
            }

            var variables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (char* entry = block; *entry != '\0';)
            {
                string text = new(entry);
                entry += text.Length + 1;
                int equals = text.IndexOf('=', 1);
                if (equals > 0)
                {
                    variables[text[..equals]] = text[(equals + 1)..];
                }
            }

            return variables;
        }
        finally
        {
            if (block != null)
            {
                _ = Win32.DestroyEnvironmentBlock(block);
            }

            _ = Win32.CloseHandle(token);
        }
    }

    private void Run(nint[] ours)
    {
        _inputPump = new WritePump(new WindowsPipe(ours[0]), closeAtEnd: !HasTerminal);
        _outputPump = new ReadPump(new WindowsPipe(ours[1]), _drain);
        if (!HasTerminal)
        {
            _errorPump = new ReadPump(new WindowsPipe(ours[2]), _drain);
        }

        new Thread(Wait, 128 * 1024) { IsBackground = true, Name = "OneSsh process wait" }.Start();
    }

    private void Wait()
    {
        _ = Win32.WaitForSingleObject(_process, Win32.INFINITE);
        uint code;
        bool known = Win32.GetExitCodeProcess(_process, &code);
        lock (_gate)
        {
            _exit.TrySetResult(_killRequested ? new(null, "KILL", false) : new(known ? code : null, null, false));
        }

        if (!HasTerminal)
        {
            _outputPump!.ProcessExited();
            _errorPump!.ProcessExited();
        }
        else
        {
            // The pseudoconsole's output only ends when it is closed. Give it a moment to render what the process wrote last.
            Thread.Sleep(100);
            _ = CloseConsole();
        }
    }

    // Closing can block until the output has been read, so it runs apart from the caller; the output pump keeps reading meanwhile.
    private Task CloseConsole()
    {
        lock (_gate)
        {
            if (_consoleClosing is null)
            {
                nint console = _console;
                _console = 0;
                _consoleClosing = console == 0 ? Task.CompletedTask : Task.Factory.StartNew(
                    () =>
                    {
                        Win32.ClosePseudoConsole(console);
                        _outputPump!.ProcessExited();
                    },
                    CancellationToken.None,
                    TaskCreationOptions.LongRunning,
                    TaskScheduler.Default);
            }

            return _consoleClosing;
        }
    }
}

// Apart from the rest because an unsafe type cannot await.
internal sealed partial class WindowsProcess
{
    private async Task Terminate()
    {
        _outputPump!.Abandon();
        _errorPump?.Abandon();

        // Closing the pseudoconsole is Windows' hangup. Processes on pipes only see their input end.
        Task closing = HasTerminal ? CloseConsole() : Task.CompletedTask;
        if (!HasTerminal)
        {
            _inputPump!.Stream.Dispose();
        }

        await Task.WhenAny(_exit.Task, Task.Delay(Protocol.TimeLimit.ForTimer(_grace))).ConfigureAwait(false);

        // Everything left in the job goes, the process included if it is still running.
        _ = Win32.TerminateJobObject(_job, 1);
        await _exit.Task.ConfigureAwait(false);
        await closing.ConfigureAwait(false);
        _inputPump!.Stop();
        _outputPump.Stop();
        _errorPump?.Stop();
        _ = Win32.CloseHandle(_job);
        _ = Win32.CloseHandle(_process);
    }
}
