using System.Buffers.Binary;

namespace RecursiveAI.OneSsh.X11;

/// <summary>The first message of an X client, which carries its authorization (X Window System protocol, "Connection
/// Setup").</summary>
internal sealed record XSetup(byte ByteOrder, ushort Major, ushort Minor, byte[] AuthorizationName, byte[] AuthorizationData)
{
    public const int HeaderLength = 12;

    /// <summary>The longest name or data taken; the protocols in use need under 20 and 30 bytes.</summary>
    public const int MaxFieldLength = 256;

    public const int MaxLength = HeaderLength + (2 * MaxFieldLength);

    /// <summary>Reads a setup from the start of <paramref name="data"/>.</summary>
    /// <returns>The bytes it took, 0 when more are needed, or -1 when these are not a setup.</returns>
    public static int TryRead(ReadOnlySpan<byte> data, out XSetup? setup)
    {
        setup = null;
        if (data.IsEmpty)
        {
            return 0;
        }

        // 'B': most significant byte first; 'l': least.
        byte order = data[0];
        if (order is not ((byte)'B' or (byte)'l'))
        {
            return -1;
        }

        if (data.Length < HeaderLength)
        {
            return 0;
        }

        ushort major = Read(data[2..], order);
        int name = Read(data[6..], order);
        int value = Read(data[8..], order);
        if (major != 11 || name > MaxFieldLength || value > MaxFieldLength)
        {
            return -1;
        }

        int length = HeaderLength + Padded(name) + Padded(value);
        if (data.Length < length)
        {
            return 0;
        }

        setup = new(order, major, Read(data[4..], order),
            data.Slice(HeaderLength, name).ToArray(), data.Slice(HeaderLength + Padded(name), value).ToArray());
        return length;
    }

    public byte[] Encode()
    {
        byte[] result = new byte[HeaderLength + Padded(AuthorizationName.Length) + Padded(AuthorizationData.Length)];
        result[0] = ByteOrder;
        Write(result.AsSpan(2), Major);
        Write(result.AsSpan(4), Minor);
        Write(result.AsSpan(6), (ushort)AuthorizationName.Length);
        Write(result.AsSpan(8), (ushort)AuthorizationData.Length);
        AuthorizationName.CopyTo(result, HeaderLength);
        AuthorizationData.CopyTo(result, HeaderLength + Padded(AuthorizationName.Length));
        return result;
    }

    private static int Padded(int length) => (length + 3) & ~3;

    private static ushort Read(ReadOnlySpan<byte> from, byte order) =>
        order == 'B' ? BinaryPrimitives.ReadUInt16BigEndian(from) : BinaryPrimitives.ReadUInt16LittleEndian(from);

    private void Write(Span<byte> to, ushort value)
    {
        if (ByteOrder == 'B')
        {
            BinaryPrimitives.WriteUInt16BigEndian(to, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(to, value);
        }
    }
}
