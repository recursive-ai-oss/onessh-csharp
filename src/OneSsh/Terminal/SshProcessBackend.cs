using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Terminal;

/// <summary>A terminal's size.</summary>
/// <param name="Columns">Width in characters.</param>
/// <param name="Rows">Height in rows.</param>
/// <param name="WidthPixels">Width in pixels, or zero when unknown.</param>
/// <param name="HeightPixels">Height in pixels, or zero when unknown.</param>
public readonly record struct SshTerminalSize(uint Columns, uint Rows, uint WidthPixels = 0, uint HeightPixels = 0)
{
    // More than any screen shows. A console may keep a buffer of the whole area, so a client is not left to choose it freely.
    internal const uint MaxSide = 2048;
}

/// <summary>What to start.</summary>
public sealed record SshProcessRequest
{
    /// <summary>The command line as the bytes of an <c>exec</c> request, run through the shell (<c>shell -c command</c>; on Windows
    /// <c>cmd.exe /d /s /c "command"</c>, where the bytes must be UTF-8). Null starts the shell itself, as a login shell.</summary>
    public ReadOnlyMemory<byte>? Command { get; init; }

    /// <summary>The pseudo-terminal asked for, or null to connect the process to pipes. <c>TERM</c> is set from
    /// <see cref="PtyRequest.Terminal"/>. A width or height of zero means 80 by 24.</summary>
    public PtyRequest? Terminal { get; init; }

    /// <summary>Variables added to, or replacing, those of <see cref="SshProcessBackendOptions.BaseEnvironment"/>.</summary>
    public IReadOnlyDictionary<string, string>? Environment { get; init; }

    /// <summary>Variables a remote client asked for. Each is added only where neither
    /// <see cref="SshProcessBackendOptions.BaseEnvironment"/>, <see cref="Environment"/> nor the terminal sets the name, so the client
    /// never replaces one of theirs.</summary>
    public IReadOnlyDictionary<string, string>? ClientEnvironment { get; init; }

    /// <summary>The directory to start in, or null for <see cref="SshProcessBackendOptions.WorkingDirectory"/>.</summary>
    public string? WorkingDirectory { get; init; }
}

/// <summary>How a process ended.</summary>
/// <param name="ExitStatus">The exit status, or null when a signal ended the process or the status could not be read. Windows exit
/// codes are 32-bit and are given unchanged.</param>
/// <param name="Signal">The signal's SSH name (without <c>SIG</c>, RFC 4254 §6.10), or null. A signal that has no SSH name is given as
/// <c>SIGn@recursiveai.org</c>, the form the RFC allows for local names.</param>
/// <param name="CoreDumped">True when the process dumped core.</param>
public sealed record SshProcessExit(uint? ExitStatus, string? Signal, bool CoreDumped);

/// <summary>A running process and its streams. Disposing it ends what it started; see
/// <see cref="SshProcessBackendOptions.KillRemainingProcesses"/>.</summary>
public interface ISshProcess : IAsyncDisposable
{
    /// <summary>The process identifier.</summary>
    int Id { get; }

    /// <summary>True when the process is on a pseudo-terminal.</summary>
    bool HasTerminal { get; }

    /// <summary>Write-only. Disposing it ends the input of a process on pipes. A pseudo-terminal has no end of input, so there the
    /// terminal stays open, as observed of OpenSSH's server.</summary>
    Stream StandardInput { get; }

    /// <summary>Read-only. With a pseudo-terminal it carries everything the terminal shows, standard error included.</summary>
    Stream StandardOutput { get; }

    /// <summary>Read-only. Empty with a pseudo-terminal.</summary>
    Stream StandardError { get; }

    /// <summary>Changes the terminal size. False without a pseudo-terminal, or after the process is disposed.</summary>
    bool Resize(SshTerminalSize size);

    /// <summary>Sends a signal by SSH name (RFC 4254 §6.10) to the terminal's foreground process group, or to the process's group
    /// without a terminal. False when the name is unknown, this system has no such signal, or the signal could not be sent (the
    /// process is disposed, for one).
    /// Windows has only <c>KILL</c>.</summary>
    bool Signal(string name);

    /// <summary>Completes when the process itself has exited. Its output may still hold unread data.</summary>
    Task<SshProcessExit> WaitForExitAsync(CancellationToken cancellationToken = default);
}

/// <summary>Starts processes for a server's shell and exec sessions.</summary>
public interface ISshProcessBackend
{
    /// <summary>Starts a process. The caller disposes it.</summary>
    /// <exception cref="ArgumentException">The command or environment holds something no process can receive, such as a NUL.</exception>
    /// <exception cref="IOException">The system could not start the process.</exception>
    /// <exception cref="SshProtocolException">The terminal modes of a <c>pty-req</c> are malformed.</exception>
    /// <exception cref="PlatformNotSupportedException">The system cannot start processes (browsers and mobile systems).</exception>
    ValueTask<ISshProcess> StartAsync(SshProcessRequest request, CancellationToken cancellationToken = default);
}

/// <summary>How <see cref="SshProcessBackend"/> runs processes.</summary>
public sealed record SshProcessBackendOptions
{
    /// <summary>The shell. Default: the account's login shell, or <c>/bin/sh</c>; on Windows <c>%ComSpec%</c>.</summary>
    public string? Shell { get; init; }

    /// <summary>The directory to start in. Default: the account's home directory, or the root directory when it does not exist.</summary>
    public string? WorkingDirectory { get; init; }

    /// <summary>The environment every process starts with. Nothing else of this process's environment is passed on. Default: on Unix
    /// <c>HOME</c>, <c>USER</c>, <c>LOGNAME</c>, <c>SHELL</c> and a fixed system <c>PATH</c>; on Windows the block the system builds
    /// for a new logon of the current user.</summary>
    public IReadOnlyDictionary<string, string>? BaseEnvironment { get; init; }

    /// <summary>How long processes get between the hangup and being killed when a process is disposed. Default 2 seconds.</summary>
    public TimeSpan HangupGracePeriod { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>When true (the default), disposing a process kills, after <see cref="HangupGracePeriod"/>, everything still running in
    /// its session (Unix) or job (Windows), including background commands that ignore hangup. Processes that started their own session
    /// are not touched. When false, Unix sessions only get the hangup. Windows always ends the whole job.</summary>
    public bool KillRemainingProcesses { get; init; } = true;

    /// <summary>After the process exits, how long its output is still read while something else holds it open (a background command).
    /// Output ends sooner once it has been quiet for a moment, and after 1 MiB more. Default 2 seconds.</summary>
    public TimeSpan OutputDrainTimeout { get; init; } = TimeSpan.FromSeconds(2);
}

/// <summary>Runs shells and commands as the user of this process, on a pseudo-terminal or on pipes. It never switches users.</summary>
[UnsupportedOSPlatform("browser")]
public sealed class SshProcessBackend : ISshProcessBackend
{
    private readonly SshProcessBackendOptions _options;

    /// <summary>Creates a backend.</summary>
    public SshProcessBackend(SshProcessBackendOptions? options = null)
    {
        _options = options ?? new SshProcessBackendOptions();
        ArgumentOutOfRangeException.ThrowIfLessThan(_options.HangupGracePeriod, TimeSpan.Zero, nameof(options));
        ArgumentOutOfRangeException.ThrowIfLessThan(_options.OutputDrainTimeout, TimeSpan.Zero, nameof(options));
    }

    /// <inheritdoc/>
    public ValueTask<ISshProcess> StartAsync(SshProcessRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.Command is { } command && command.Span.Contains((byte)0))
        {
            throw new ArgumentException("A command cannot contain a NUL byte.", nameof(request));
        }

        CheckEnvironment(_options.BaseEnvironment);
        CheckEnvironment(request.Environment);
        CheckEnvironment(request.ClientEnvironment);
        CheckText(request.Terminal?.Terminal);

        if (OperatingSystem.IsWindows())
        {
            return new(Windows.WindowsProcess.Start(request, _options));
        }

        if (IsUnix)
        {
            return new(Unix.UnixProcess.Start(request, _options));
        }

        throw new PlatformNotSupportedException("Starting processes needs Linux, macOS or Windows.");
    }

    // Android reports itself as Linux to some checks and iOS shares macOS's kernel; neither lets an app spawn shells.
    [SupportedOSPlatformGuard("linux")]
    [SupportedOSPlatformGuard("macos")]
    internal static bool IsUnix => (OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid()) || OperatingSystem.IsMacOS();

    private static void CheckEnvironment(IReadOnlyDictionary<string, string>? environment)
    {
        foreach ((string name, string value) in environment ?? new Dictionary<string, string>())
        {
            if (name.Length == 0 || name.IndexOf('=', 1) >= 0)
            {
                throw new ArgumentException("An environment variable name is empty or contains '='.", nameof(environment));
            }

            CheckText(name);
            CheckText(value);
        }
    }

    private static void CheckText(string? text)
    {
        if (text is not null && text.Contains('\0'))
        {
            throw new ArgumentException("Process text cannot contain a NUL character.", nameof(text));
        }
    }
}
