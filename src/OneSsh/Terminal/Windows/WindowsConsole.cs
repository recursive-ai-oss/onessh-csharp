using System.Runtime.Versioning;
using System.Text;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Terminal.Windows;

/// <summary>Keys of a console read as UTF-8 bytes. With virtual-terminal input on, special keys arrive as escape sequences.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsKeys(nint console) : IPolledHandle
{
    private const ushort AltKey = 0x12;

    private readonly Encoder _encoder = Encoding.UTF8.GetEncoder();

    public int Read(Span<byte> buffer, int waitMilliseconds)
    {
        if (Win32.WaitForSingleObject(console, (uint)waitMilliseconds) != 0)
        {
            return 0;
        }

        // One record at a time, so a repeated key always fits what remains of the buffer.
        Win32.InputRecord record;
        uint read;
        if (!Win32.ReadConsoleInput(console, &record, 1, &read))
        {
            return -1;
        }

        // A character composed with Alt and the number pad arrives when Alt is released.
        if (read == 0 || record.EventType != Win32.KEY_EVENT || record.Character == '\0'
            || (record.KeyDown == 0 && record.VirtualKey != AltKey))
        {
            return 0;
        }

        Span<char> character = [record.Character];
        int total = 0;
        for (int i = Math.Max((int)record.RepeatCount, 1); i > 0 && total + 4 <= buffer.Length; i--)
        {
            total += _encoder.GetBytes(character, buffer[total..], flush: false);
        }

        return total;
    }

    public int Write(ReadOnlySpan<byte> data, int waitMilliseconds) => -1;

    public void Dispose()
    {
    }
}

/// <summary>A standard handle written with <c>WriteFile</c>; it is not ours to close.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsStandardOutput(nint handle) : IPolledHandle
{
    public int Read(Span<byte> buffer, int waitMilliseconds) => -1;

    public int Write(ReadOnlySpan<byte> data, int waitMilliseconds)
    {
        fixed (byte* pointer = data)
        {
            uint written;
            return Win32.WriteFile(handle, pointer, (uint)data.Length, &written, null) ? (int)written : -1;
        }
    }

    public void Dispose()
    {
    }
}

/// <summary>The Windows console, put into virtual-terminal mode for a remote shell.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsConsole : IConsoleDevice
{
    private readonly nint _input = Win32.GetStdHandle(Win32.STD_INPUT_HANDLE);
    private readonly nint _output = Win32.GetStdHandle(Win32.STD_OUTPUT_HANDLE);
    private readonly HandleOutputStream _outputStream;
    private readonly HandleOutputStream _errorStream;
    private ReadPump? _pump;
    private Stream? _redirected;
    private (uint Input, uint? Output, uint InputPage, uint OutputPage)? _saved;

    public WindowsConsole()
    {
        _outputStream = new(new WindowsStandardOutput(_output));
        _errorStream = new(new WindowsStandardOutput(Win32.GetStdHandle(Win32.STD_ERROR_HANDLE)));
    }

    public bool IsInputTerminal => Mode(_input) is not null;

    public bool IsOutputTerminal => Mode(_output) is not null;

    public Stream Input => IsInputTerminal
        ? (_pump ??= new ReadPump(new WindowsKeys(_input), TimeSpan.Zero, 4096)).Stream
        : (_redirected ??= Console.OpenStandardInput());

    public Stream Output => _outputStream;

    public Stream Error => _errorStream;

    public SshTerminalSize? GetSize()
    {
        Win32.ScreenBufferInfo information;
        if (!Win32.GetConsoleScreenBufferInfo(_output, &information))
        {
            return null;
        }

        return new((uint)(information.Right - information.Left + 1), (uint)(information.Bottom - information.Top + 1));
    }

    // A Windows console has no termios settings to describe. It does deliver UTF-8 (RFC 8160, IUTF8).
    public IReadOnlyList<SshTerminalMode> Modes() => [new(42, 1)];

    public bool EnterRaw()
    {
        if (Mode(_input) is not { } input)
        {
            return false;
        }

        _saved ??= (input, Mode(_output), Win32.GetConsoleCP(), Win32.GetConsoleOutputCP());
        uint raw = (input & ~(Win32.ENABLE_PROCESSED_INPUT | Win32.ENABLE_LINE_INPUT | Win32.ENABLE_ECHO_INPUT))
            | Win32.ENABLE_VIRTUAL_TERMINAL_INPUT;
        if (!Win32.SetConsoleMode(_input, raw))
        {
            _saved = null;
            return false;
        }

        if (Mode(_output) is { } output)
        {
            _ = Win32.SetConsoleMode(_output, output | Win32.ENABLE_VIRTUAL_TERMINAL_PROCESSING | Win32.DISABLE_NEWLINE_AUTO_RETURN);
        }

        _ = Win32.SetConsoleCP(Win32.CP_UTF8);
        _ = Win32.SetConsoleOutputCP(Win32.CP_UTF8);
        return true;
    }

    public void Restore()
    {
        if (_saved is { } saved)
        {
            _ = Win32.SetConsoleMode(_input, saved.Input);
            if (saved.Output is { } output)
            {
                _ = Win32.SetConsoleMode(_output, output);
            }

            _ = Win32.SetConsoleCP(saved.InputPage);
            _ = Win32.SetConsoleOutputCP(saved.OutputPage);
            _saved = null;
        }
    }

    public void StopInput()
    {
        _pump?.Stop();
        _pump = null;
    }

    public void Dispose() => StopInput();

    /// <summary>The console settings raw mode changes, for the tests to compare.</summary>
    internal static string State() =>
        $"state {Mode(Win32.GetStdHandle(Win32.STD_INPUT_HANDLE))} {Mode(Win32.GetStdHandle(Win32.STD_OUTPUT_HANDLE))} "
        + $"{Win32.GetConsoleCP()} {Win32.GetConsoleOutputCP()} end";

    private static uint? Mode(nint handle)
    {
        uint mode;
        return Win32.GetConsoleMode(handle, &mode) ? mode : null;
    }
}
