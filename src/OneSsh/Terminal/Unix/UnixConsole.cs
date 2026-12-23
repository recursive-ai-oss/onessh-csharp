using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Terminal.Unix;

/// <summary>The console on the standard descriptors (termios(3)).</summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed unsafe class UnixConsole : IConsoleDevice
{
    private readonly int _input;
    private readonly int _output;
    private readonly UnixDescriptor? _owned;
    private readonly HandleOutputStream _outputStream;
    private readonly HandleOutputStream _errorStream;
    private ReadPump? _pump;
    private byte[]? _saved;

    public UnixConsole(int input, int output, int error, bool owned = false)
    {
        _owned = owned ? new UnixDescriptor(input) : null;
        _input = input;
        _output = output;
        _outputStream = new(new UnixDescriptor(output, owned: false));
        _errorStream = new(new UnixDescriptor(error, owned: false));
    }

    public bool IsInputTerminal => Libc.isatty(_input) == 1;

    public bool IsOutputTerminal => Libc.isatty(_output) == 1;

    // Reading starts on first use, so a console opened only for its size consumes no input.
    public Stream Input => (_pump ??= new ReadPump(new UnixDescriptor(_input, owned: false), TimeSpan.Zero, 4096)).Stream;

    public Stream Output => _outputStream;

    public Stream Error => _errorStream;

    public SshTerminalSize? GetSize()
    {
        Libc.WindowSize window;
        // As ssh does, the size still comes from standard input when only the output is redirected.
        int descriptor = IsOutputTerminal ? _output : _input;
        if (Libc.isatty(descriptor) != 1 || Libc.Ioctl(descriptor, Libc.TIOCGWINSZ, &window) != 0 || window.Columns == 0 || window.Rows == 0)
        {
            return null;
        }

        return new(window.Columns, window.Rows, window.WidthPixels, window.HeightPixels);
    }

    public IReadOnlyList<SshTerminalMode> Modes()
    {
        byte[] settings = _saved ?? new byte[Termios.Size];
        return _saved is not null || Termios.TryGet(_input, settings) ? Termios.Capture(settings) : [];
    }

    public bool EnterRaw()
    {
        byte[] settings = new byte[Termios.Size];
        if (!IsInputTerminal || !Termios.TryGet(_input, settings))
        {
            return false;
        }

        byte[] original = _saved ?? (byte[])settings.Clone();
        Termios.MakeRaw(settings);
        if (!Termios.TrySet(_input, settings))
        {
            return false;
        }

        _saved = original;
        return true;
    }

    public void Restore()
    {
        if (_saved is { } settings)
        {
            _ = Termios.TrySet(_input, settings);
            _saved = null;
        }
    }

    public void StopInput()
    {
        _pump?.Stop();
        _pump = null;
    }

    public void Dispose()
    {
        StopInput();
        _owned?.Dispose();
    }
}
