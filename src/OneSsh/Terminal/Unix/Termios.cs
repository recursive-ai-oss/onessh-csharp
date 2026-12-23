using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Terminal.Unix;

/// <summary>
/// The terminal modes of RFC 4254 §8 and IUTF8 (RFC 8160) on a <c>termios</c> structure (termios(3)), held as bytes because its layout
/// differs: Linux has 32-bit flag words and 32 control characters after a line-discipline byte, macOS 64-bit flag words and 20.
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal static unsafe class Termios
{
    /// <summary>More than either system's structure.</summary>
    public const int Size = 128;

    private const byte Disabled = 255;
    private const byte InputSpeed = 128;
    private const byte OutputSpeed = 129;

    private static readonly bool Mac = Libc.IsMac;

    // Opcode, index into c_cc. RFC opcodes 11 (VDSUSP) and 17 (VSTATUS) exist only on macOS, 16 (VSWTCH) only on Linux.
    private static readonly (byte OpCode, int Index)[] Characters = Mac
        ? [(1, 8), (2, 9), (3, 3), (4, 5), (5, 0), (6, 1), (7, 2), (8, 12), (9, 13), (10, 10), (11, 11), (12, 6), (13, 4), (14, 14), (17, 18), (18, 15)]
        : [(1, 0), (2, 1), (3, 2), (4, 3), (5, 4), (6, 11), (7, 16), (8, 8), (9, 9), (10, 10), (12, 12), (13, 14), (14, 15), (16, 7), (18, 13)];

    private enum Word
    {
        Input,
        Output,
        Control,
        Local,
    }

    private static readonly (byte OpCode, Word Word, uint Mask)[] Flags = Mac
        ?
        [
            (30, Word.Input, 0x4), (31, Word.Input, 0x8), (32, Word.Input, 0x10), (33, Word.Input, 0x20), (34, Word.Input, 0x40),
            (35, Word.Input, 0x80), (36, Word.Input, 0x100), (38, Word.Input, 0x200), (39, Word.Input, 0x800), (40, Word.Input, 0x400),
            (41, Word.Input, 0x2000), (42, Word.Input, 0x4000),
            (50, Word.Local, 0x80), (51, Word.Local, 0x100), (53, Word.Local, 0x8), (54, Word.Local, 0x2), (55, Word.Local, 0x4),
            (56, Word.Local, 0x10), (57, Word.Local, 0x80000000), (58, Word.Local, 0x400000), (59, Word.Local, 0x400),
            (60, Word.Local, 0x40), (61, Word.Local, 0x1), (62, Word.Local, 0x20000000),
            (70, Word.Output, 0x1), (72, Word.Output, 0x2), (73, Word.Output, 0x10), (74, Word.Output, 0x20), (75, Word.Output, 0x40),
            (92, Word.Control, 0x1000), (93, Word.Control, 0x2000),
        ]
        :
        [
            (30, Word.Input, 0x4), (31, Word.Input, 0x8), (32, Word.Input, 0x10), (33, Word.Input, 0x20), (34, Word.Input, 0x40),
            (35, Word.Input, 0x80), (36, Word.Input, 0x100), (37, Word.Input, 0x200), (38, Word.Input, 0x400), (39, Word.Input, 0x800),
            (40, Word.Input, 0x1000), (41, Word.Input, 0x2000), (42, Word.Input, 0x4000),
            (50, Word.Local, 0x1), (51, Word.Local, 0x2), (52, Word.Local, 0x4), (53, Word.Local, 0x8), (54, Word.Local, 0x10),
            (55, Word.Local, 0x20), (56, Word.Local, 0x40), (57, Word.Local, 0x80), (58, Word.Local, 0x100), (59, Word.Local, 0x8000),
            (60, Word.Local, 0x200), (61, Word.Local, 0x800), (62, Word.Local, 0x4000),
            (70, Word.Output, 0x1), (71, Word.Output, 0x2), (72, Word.Output, 0x4), (73, Word.Output, 0x8), (74, Word.Output, 0x10),
            (75, Word.Output, 0x20),
            (92, Word.Control, 0x100), (93, Word.Control, 0x200),
        ];

    // CSIZE and its two values that have opcodes, 90 (CS7) and 91 (CS8).
    private static readonly uint CharacterSizeMask = Mac ? 0x300u : 0x30u;
    private static readonly uint SevenBits = Mac ? 0x200u : 0x20u;
    private static readonly uint EightBits = Mac ? 0x300u : 0x30u;

    private static readonly int ControlCharacters = Mac ? 32 : 17;
    private static readonly byte NoCharacter = Mac ? (byte)0xff : (byte)0;

    // Older glibc names speeds by small codes, newer glibc and macOS by the rate itself. Index is the code.
    private static readonly uint[] LowCodes = [0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400];
    private static readonly uint[] HighCodes = [57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000];
    private const uint FirstHighCode = 0x1001;

    /// <summary>Reads a terminal's settings into <paramref name="settings"/>, which has <see cref="Size"/> bytes.</summary>
    public static bool TryGet(int fd, Span<byte> settings)
    {
        fixed (byte* pointer = settings)
        {
            return Libc.tcgetattr(fd, pointer) == 0;
        }
    }

    public static bool TrySet(int fd, ReadOnlySpan<byte> settings)
    {
        fixed (byte* pointer = settings)
        {
            int result;
            while ((result = Libc.tcsetattr(fd, Libc.TCSANOW, pointer)) != 0 && Marshal.GetLastPInvokeError() == Libc.EINTR)
            {
            }

            return result == 0;
        }
    }

    public static void MakeRaw(Span<byte> settings)
    {
        fixed (byte* pointer = settings)
        {
            Libc.cfmakeraw(pointer);
        }
    }

    /// <summary>Applies the modes this system has; the others are ignored, as RFC 4254 §8 allows.</summary>
    public static void Apply(Span<byte> settings, IReadOnlyList<SshTerminalMode> modes)
    {
        foreach ((byte opCode, uint value) in modes)
        {
            if (opCode is 90 or 91)
            {
                if (value != 0)
                {
                    uint control = Read(settings, Word.Control) & ~CharacterSizeMask;
                    Write(settings, Word.Control, control | (opCode == 90 ? SevenBits : EightBits));
                }
            }
            else if (opCode is InputSpeed or OutputSpeed)
            {
                SetSpeed(settings, opCode == InputSpeed, value);
            }
            else if (Array.FindIndex(Characters, c => c.OpCode == opCode) is var c && c >= 0)
            {
                // 255 means no character. A value that is not a byte cannot be one either.
                settings[ControlCharacters + Characters[c].Index] = value >= Disabled ? NoCharacter : (byte)value;
            }
            else if (Array.FindIndex(Flags, f => f.OpCode == opCode) is var f && f >= 0)
            {
                uint word = Read(settings, Flags[f].Word);
                Write(settings, Flags[f].Word, value != 0 ? word | Flags[f].Mask : word & ~Flags[f].Mask);
            }
        }
    }

    /// <summary>Every mode this system has, as a client sends them in <c>pty-req</c>.</summary>
    public static List<SshTerminalMode> Capture(ReadOnlySpan<byte> settings)
    {
        var modes = new List<SshTerminalMode>(Characters.Length + Flags.Length + 4);
        foreach ((byte opCode, int index) in Characters)
        {
            byte character = settings[ControlCharacters + index];
            modes.Add(new(opCode, character == NoCharacter ? Disabled : character));
        }

        foreach ((byte opCode, Word word, uint mask) in Flags)
        {
            modes.Add(new(opCode, (Read(settings, word) & mask) != 0 ? 1u : 0u));
        }

        uint size = Read(settings, Word.Control) & CharacterSizeMask;
        modes.Add(new(90, size == SevenBits ? 1u : 0u));
        modes.Add(new(91, size == EightBits ? 1u : 0u));
        fixed (byte* pointer = settings)
        {
            modes.Add(new(InputSpeed, Rate((uint)Libc.cfgetispeed(pointer))));
            modes.Add(new(OutputSpeed, Rate((uint)Libc.cfgetospeed(pointer))));
        }

        return modes;
    }

    private static uint Rate(uint speed)
    {
        if (Mac)
        {
            return speed;
        }

        if (speed < LowCodes.Length)
        {
            return LowCodes[speed];
        }

        return speed >= FirstHighCode && speed < FirstHighCode + HighCodes.Length ? HighCodes[speed - FirstHighCode] : speed;
    }

    private static void SetSpeed(Span<byte> settings, bool input, uint rate)
    {
        if (rate == 0)
        {
            // Zero asks a serial line to hang up.
            return;
        }

        fixed (byte* pointer = settings)
        {
            if (Set(pointer, input, rate) == 0 || Mac)
            {
                return;
            }

            // A library that wants codes refuses the rate; translate it.
            int low = Array.IndexOf(LowCodes, rate);
            int high = Array.IndexOf(HighCodes, rate);
            if (low >= 0)
            {
                _ = Set(pointer, input, (uint)low);
            }
            else if (high >= 0)
            {
                _ = Set(pointer, input, FirstHighCode + (uint)high);
            }
        }

        static int Set(byte* pointer, bool input, uint speed) =>
            input ? Libc.cfsetispeed(pointer, speed) : Libc.cfsetospeed(pointer, speed);
    }

    // All flags in use fit the low 32 bits, which on these little-endian systems come first in a 64-bit word.
    private static int Offset(Word word) => (int)word * (Mac ? 8 : 4);

    private static uint Read(ReadOnlySpan<byte> settings, Word word) => MemoryMarshal.Read<uint>(settings[Offset(word)..]);

    private static void Write(Span<byte> settings, Word word, uint value) => MemoryMarshal.Write(settings[Offset(word)..], in value);
}
