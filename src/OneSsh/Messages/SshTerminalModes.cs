using System.Buffers.Binary;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>One terminal mode of a <c>pty-req</c>.</summary>
/// <param name="OpCode">The mode's opcode (RFC 4254 §8; 42 is IUTF8, RFC 8160).</param>
/// <param name="Value">The mode's argument.</param>
public readonly record struct SshTerminalMode(byte OpCode, uint Value);

/// <summary>The encoded terminal modes of RFC 4254 §8.</summary>
public static class SshTerminalModes
{
    // Opcodes 1 to 159 carry a uint32; 0 ends the list and 160 to 255 stop parsing.
    private const byte End = 0;
    private const byte FirstUndefined = 160;

    /// <summary>Decodes the list. Parsing stops at TTY_OP_END or an opcode of 160 or above.</summary>
    public static IReadOnlyList<SshTerminalMode> Parse(ReadOnlySpan<byte> encoded)
    {
        var modes = new List<SshTerminalMode>();
        while (!encoded.IsEmpty && encoded[0] != End && encoded[0] < FirstUndefined)
        {
            if (encoded.Length < 5 || modes.Count == 256)
            {
                throw Codec.Error("the terminal modes are truncated or too many");
            }

            modes.Add(new SshTerminalMode(encoded[0], BinaryPrimitives.ReadUInt32BigEndian(encoded[1..])));
            encoded = encoded[5..];
        }

        return modes;
    }

    /// <summary>Encodes the list, ending it with TTY_OP_END.</summary>
    public static byte[] Encode(IReadOnlyList<SshTerminalMode> modes)
    {
        ArgumentNullException.ThrowIfNull(modes);
        var encoded = new byte[(modes.Count * 5) + 1];
        for (int i = 0; i < modes.Count; i++)
        {
            if (modes[i].OpCode is End or >= FirstUndefined)
            {
                throw new ArgumentException("A terminal mode opcode must be 1 to 159.", nameof(modes));
            }

            encoded[i * 5] = modes[i].OpCode;
            BinaryPrimitives.WriteUInt32BigEndian(encoded.AsSpan((i * 5) + 1), modes[i].Value);
        }

        return encoded;
    }
}
