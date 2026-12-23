using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Terminal;

/// <summary>
/// This process's own console, for a client shell: raw mode, size, size changes and byte streams.
/// <para>Raw mode is undone by <see cref="Restore"/> and <see cref="Dispose"/> (so a <c>using</c> covers normal exit, exceptions and
/// cancellation), when the token given to <see cref="EnterRawMode"/> is cancelled, when the process exits or dies of an unhandled
/// exception, and on SIGINT, SIGQUIT, SIGTERM and SIGHUP (on Windows the matching console events). Those signals then take their
/// usual effect; an application that cancels one and carries on is left with the console restored. Nothing can restore it after a
/// forced kill. In raw mode Ctrl+C is not a signal: it is read as a byte, for the remote side.</para>
/// <para>Do not use <see cref="Console"/>'s input functions while this object is in use.</para>
/// </summary>
[UnsupportedOSPlatform("browser")]
public sealed class SshConsole : IDisposable
{
    private readonly object _gate = new();
    private readonly IConsoleDevice _device;
    private readonly Stream _input;
    private readonly Stream _output;
    private readonly Stream _error;
    private readonly List<PosixSignalRegistration> _signals = [];
    private CancellationTokenRegistration _cancellation;
    private Timer? _resizeTimer;
    private SshTerminalSize? _lastSize;
    private bool _raw;
    private bool _disposed;
    private bool _hooked;
    private int _writing;
    private bool _closed;

    internal SshConsole(IConsoleDevice device)
    {
        _device = device;
        _input = new GuardedStream(this, static d => d.Input, reads: true);
        _output = new GuardedStream(this, static d => d.Output, reads: false);
        _error = new GuardedStream(this, static d => d.Error, reads: false);
        _lastSize = device.GetSize();
        if (!device.IsOutputTerminal && !device.IsInputTerminal)
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            // Windows has no resize signal, and resize events are only delivered to whoever is reading input.
            _resizeTimer = new Timer(_ => CheckSize(), null, 250, 250);
        }
        else
        {
            _signals.Add(PosixSignalRegistration.Create(PosixSignal.SIGWINCH, _ => CheckSize()));
        }
    }

    /// <summary>The terminal size changed. Raised on a thread-pool thread.</summary>
    public event Action<SshTerminalSize>? SizeChanged;

    /// <summary>False when standard input is redirected: there is then no raw mode.</summary>
    public bool IsInputTerminal => ReadsInput && _device.IsInputTerminal;

    /// <summary>Whether the console's input is read. False sends end of file at once and counts the input as no terminal, as
    /// <c>ssh -n</c> and <c>StdinNull</c> do. Default true.</summary>
    public bool ReadsInput { get; set; } = true;

    /// <summary>False when standard output is redirected.</summary>
    public bool IsOutputTerminal => _device.IsOutputTerminal;

    /// <summary>The terminal's size: that of standard output, else (except on Windows) of standard input. Null when there is
    /// none, and after <see cref="Dispose"/>.</summary>
    public SshTerminalSize? Size
    {
        get
        {
            lock (_gate)
            {
                return _disposed ? null : _device.GetSize();
            }
        }
    }

    /// <summary>Standard input as bytes, redirected or not. On a terminal, reads can be cancelled, and keys arrive as typed only in
    /// raw mode. Like <see cref="Output"/> and <see cref="Error"/>, it throws <see cref="ObjectDisposedException"/> once the
    /// console is disposed.</summary>
    public Stream Input => ReadsInput ? _input : Stream.Null;

    /// <summary>Standard output as bytes.</summary>
    public Stream Output => _output;

    /// <summary>Standard error as bytes.</summary>
    public Stream Error => _error;

    /// <summary>Opens this process's console. It changes nothing until <see cref="EnterRawMode"/>.</summary>
    /// <exception cref="PlatformNotSupportedException">There is no console: browsers and mobile systems.</exception>
    public static SshConsole Open()
    {
        if (OperatingSystem.IsWindows())
        {
            return new(new Windows.WindowsConsole());
        }

        if (SshProcessBackend.IsUnix)
        {
            return new(new Unix.UnixConsole(0, 1, 2));
        }

        throw new PlatformNotSupportedException("A console needs Linux, macOS or Windows.");
    }

    /// <summary>The terminal this process is run from, whatever its standard streams are redirected to: where a question to the
    /// user belongs. Null when there is none, so that nothing is asked.</summary>
    /// <remarks>On Linux and macOS this is <c>/dev/tty</c>, and <see cref="Error"/> writes to it too. On Windows it is the
    /// console of the standard streams, so null when input or output is redirected. Dispose it before another console reads the
    /// same terminal.</remarks>
    /// <exception cref="PlatformNotSupportedException">There is no console: browsers and mobile systems.</exception>
    public static SshConsole? OpenTerminal()
    {
        if (OperatingSystem.IsWindows())
        {
            return Console.IsInputRedirected || Console.IsOutputRedirected ? null : Open();
        }

        if (!SshProcessBackend.IsUnix)
        {
            throw new PlatformNotSupportedException("A console needs Linux, macOS or Windows.");
        }

        int terminal = Unix.Libc.open("/dev/tty", Unix.Libc.O_RDWR | Unix.Libc.O_NOCTTY | Unix.Libc.O_CLOEXEC);
        return terminal < 0 ? null : new(new Unix.UnixConsole(terminal, terminal, terminal, owned: true));
    }

    /// <summary>
    /// Turns off echo, line editing, signal keys and output processing, until <see cref="Restore"/> (see the type's remarks).
    /// Returns false, changing nothing, when standard input is not a terminal.
    /// </summary>
    public bool EnterRawMode(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_raw)
            {
                return true;
            }

            if (!_device.EnterRaw())
            {
                return false;
            }

            _raw = true;
            AppDomain.CurrentDomain.ProcessExit += OnExit;
            AppDomain.CurrentDomain.UnhandledException += OnExit;
            if (!_hooked)
            {
                HookSignals();
                _hooked = true;
            }
        }

        _cancellation.Dispose();
        _cancellation = cancellationToken.Register(Restore);
        return true;
    }

    private void HookSignals()
    {
        foreach (PosixSignal signal in new[] { PosixSignal.SIGINT, PosixSignal.SIGQUIT, PosixSignal.SIGTERM, PosixSignal.SIGHUP })
        {
            // A signal the process was started to ignore (nohup, a background job) ends nothing, so the terminal stays raw.
            if ((OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) && Unix.Libc.IsIgnored(signal))
            {
                continue;
            }

            _signals.Add(PosixSignalRegistration.Create(signal, _ => Restore()));
        }

        if (!OperatingSystem.IsWindows())
        {
            // After a stop and continue the shell has put its own settings back.
            _signals.Add(PosixSignalRegistration.Create(PosixSignal.SIGCONT, _ => Reapply()));
        }
    }

    /// <summary>Puts the console back as it was before <see cref="EnterRawMode"/>. Safe to call at any time.</summary>
    public void Restore()
    {
        lock (_gate)
        {
            if (_raw)
            {
                _raw = false;
                _device.Restore();
                AppDomain.CurrentDomain.ProcessExit -= OnExit;
                AppDomain.CurrentDomain.UnhandledException -= OnExit;
            }
        }
    }

    /// <summary>The <c>pty-req</c> describing this console (its size and terminal modes as they were before raw mode), or null when
    /// input is redirected or no size is known. <paramref name="terminal"/> defaults to the <c>TERM</c> variable.</summary>
    public PtyRequest? CreatePtyRequest(string? terminal = null)
    {
        if (!IsInputTerminal || Size is not { } size)
        {
            return null;
        }

        terminal ??= Environment.GetEnvironmentVariable("TERM") ?? (OperatingSystem.IsWindows() ? "xterm-256color" : "");
        lock (_gate)
        {
            return new PtyRequest(
                terminal, size.Columns, size.Rows, size.WidthPixels, size.HeightPixels, SshTerminalModes.Encode(_device.Modes()));
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _cancellation.Dispose();
        List<PosixSignalRegistration> signals;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Restore();
            signals = [.. _signals];
            _signals.Clear();
        }

        // Outside the lock: a handler waiting for it must be able to finish.
        foreach (PosixSignalRegistration registration in signals)
        {
            registration.Dispose();
        }

        _resizeTimer?.Dispose();
        _device.StopInput();
        Close();
    }

    // Closes the device once, and not under a write: its descriptor number could be reused while the write goes on.
    private void Close()
    {
        lock (_gate)
        {
            if (_closed || !_disposed || _writing > 0)
            {
                return;
            }

            _closed = true;
        }

        _device.Dispose();
    }

    private Stream Use(Func<IConsoleDevice, Stream> choose, bool writing)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            Stream stream = choose(_device);
            if (writing)
            {
                _writing++;
            }

            return stream;
        }
    }

    private void Written()
    {
        lock (_gate)
        {
            _writing--;
        }

        Close();
    }

    private void OnExit(object? sender, EventArgs e) => Restore();

    private void Reapply()
    {
        lock (_gate)
        {
            if (_raw)
            {
                _ = _device.EnterRaw();
            }
        }
    }

    // A stream of the console's that stops working with it, rather than use a descriptor that may be something else by then.
    private sealed class GuardedStream(SshConsole console, Func<IConsoleDevice, Stream> choose, bool reads) : Stream
    {
        public override bool CanRead => reads;

        public override bool CanSeek => false;

        public override bool CanWrite => !reads;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer) => Source().Read(buffer);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Source().ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Stream target = Target();
            try
            {
                target.Write(buffer);
            }
            finally
            {
                console.Written();
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Stream target = Target();
            try
            {
                await target.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                console.Written();
            }
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        private Stream Source() => reads ? console.Use(choose, writing: false) : throw new NotSupportedException();

        private Stream Target() => reads ? throw new NotSupportedException() : console.Use(choose, writing: true);
    }

    private void CheckSize()
    {
        SshTerminalSize? size;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            size = _device.GetSize();
            if (size == _lastSize)
            {
                return;
            }

            _lastSize = size;
        }

        if (size is { } changed)
        {
            SizeChanged?.Invoke(changed);
        }
    }
}

/// <summary>The operating system's side of <see cref="SshConsole"/>.</summary>
internal interface IConsoleDevice : IDisposable
{
    bool IsInputTerminal { get; }

    bool IsOutputTerminal { get; }

    Stream Input { get; }

    Stream Output { get; }

    Stream Error { get; }

    SshTerminalSize? GetSize();

    /// <summary>The terminal modes as they were outside raw mode.</summary>
    IReadOnlyList<SshTerminalMode> Modes();

    /// <summary>Saves the settings the first time, and applies raw mode. False when input is not a terminal.</summary>
    bool EnterRaw();

    void Restore();

    /// <summary>Stops reading input; the descriptors stay open until disposal.</summary>
    void StopInput();
}

/// <summary>Writes a handle directly, with no buffering and none of <see cref="Console"/>'s terminal handling.</summary>
internal sealed class HandleOutputStream(IPolledHandle handle) : Stream
{
    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            int written = handle.Write(buffer, 100);
            if (written < 0)
            {
                throw new IOException("Writing to the console failed.");
            }

            buffer = buffer[written..];
        }
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}
