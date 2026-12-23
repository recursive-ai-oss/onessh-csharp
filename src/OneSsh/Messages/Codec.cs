using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>Reads the body of a message after its number.</summary>
internal delegate T BodyReader<out T>(ref SshReader reader);

/// <summary>The pieces of the message codecs that OneCrypto's SSH reader and writer do not provide, and the hard ceilings every decoder
/// applies before the configured limits do.</summary>
internal static class Codec
{
    /// <summary>No payload is ever decoded past this size, whatever the configured packet limit.</summary>
    public const int MaxPayloadLength = 1024 * 1024;

    /// <summary>RFC 4251 §6: names are at most 64 characters.</summary>
    public const int MaxNameLength = 64;

    /// <summary>The most entries accepted in any counted list (prompts, extensions, host keys, mechanisms).</summary>
    public const int MaxListCount = 64;

    /// <summary>The most names accepted in one <c>name-list</c>, several times what implementations offer.</summary>
    public const int MaxNamesPerList = 256;

    private static readonly UTF8Encoding Strict = new(false, true);

    public static T Decode<T>(ReadOnlySpan<byte> payload, SshMessageNumber number, BodyReader<T> body)
    {
        try
        {
            SshReader reader = Open(payload, number);
            T message = body(ref reader);
            reader.ThrowIfNotEmpty();
            return message;
        }
        catch (SshParseException ex)
        {
            throw Malformed(number, ex);
        }
    }

    /// <summary>Checks the size and message number and returns a reader positioned after the number.</summary>
    public static SshReader Open(ReadOnlySpan<byte> payload, SshMessageNumber number)
    {
        if (payload.Length > MaxPayloadLength)
        {
            throw Error($"a message of {payload.Length} bytes is over the {MaxPayloadLength}-byte limit");
        }

        var reader = new SshReader(payload, "SSH message");
        if (payload.IsEmpty || reader.ReadByte() != (byte)number)
        {
            throw Error($"expected message number {(byte)number}");
        }

        return reader;
    }

    public static SshProtocolException Malformed(SshMessageNumber number, SshParseException ex) =>
        new(SshDisconnectReason.ProtocolError, $"Malformed message {(byte)number}: {ex.Message}", ex);

    public static SshProtocolException Error(string message) => new(SshDisconnectReason.ProtocolError, message);

    public static byte[] ToPayload(this ISshMessage message)
    {
        using var writer = new SshWriter();
        message.Write(writer);
        return writer.ToArray();
    }

    public static void WriteNumber(this SshWriter writer, SshMessageNumber number)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteByte((byte)number);
    }

    // RFC 4251 §5: any non-zero value is TRUE.
    public static bool ReadBoolean(this ref SshReader reader) => reader.ReadByte() != 0;

    public static void WriteBoolean(this SshWriter writer, bool value) => writer.WriteByte(value ? (byte)1 : (byte)0);

    public static byte[] ReadBytes(this ref SshReader reader) => reader.ReadString().ToArray();

    /// <summary>Takes every unread byte, for messages whose tail this library does not parse.</summary>
    public static byte[] ReadRest(this ref SshReader reader)
    {
        var rest = reader.Remaining.ToArray();
        reader = new SshReader([], "SSH message");
        return rest;
    }

    /// <summary>Reads strings until the message ends.</summary>
    public static IReadOnlyList<ReadOnlyMemory<byte>> ReadStrings(this ref SshReader reader)
    {
        var strings = new List<ReadOnlyMemory<byte>>();
        while (reader.HasData)
        {
            if (strings.Count == MaxListCount)
            {
                throw Error("a list is over the limit");
            }

            strings.Add(reader.ReadBytes());
        }

        return strings;
    }

    /// <summary>Reads a string that identifies something: it must be valid UTF-8.</summary>
    public static string ReadUtf8(this ref SshReader reader)
    {
        ReadOnlySpan<byte> bytes = reader.ReadString();
        try
        {
            return Strict.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw Error("a text field is not valid UTF-8");
        }
    }

    /// <summary>Reads text meant for people; invalid bytes are replaced.</summary>
    public static string ReadText(this ref SshReader reader) => Encoding.UTF8.GetString(reader.ReadString());

    /// <summary>Encodes text exactly; a lone surrogate is an argument error, not a replacement character.</summary>
    public static byte[] Utf8Bytes(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Strict.GetBytes(value);
    }

    public static void WriteUtf8(this SshWriter writer, string value) => writer.WriteString(Encoding.UTF8.GetBytes(value));

    /// <summary>Reads a <c>name-list</c> (RFC 4251 §5): comma-separated, printable ASCII, no empty names.</summary>
    public static IReadOnlyList<string> ReadNameList(this ref SshReader reader)
    {
        ReadOnlySpan<byte> list = reader.ReadString();
        if (list.IsEmpty)
        {
            return [];
        }

        var names = new List<string>();
        foreach (Range range in list.Split((byte)','))
        {
            if (names.Count == MaxNamesPerList)
            {
                throw Error("a name list holds too many names");
            }

            ReadOnlySpan<byte> name = list[range];
            if (name.IsEmpty || name.Length > MaxNameLength || name.ContainsAnyExceptInRange((byte)0x21, (byte)0x7E))
            {
                throw Error("a name list holds an empty, over-long or non-ASCII name");
            }

            names.Add(Encoding.ASCII.GetString(name));
        }

        return names;
    }

    public static void WriteNameList(this SshWriter writer, IReadOnlyList<string> names)
    {
        foreach (string name in names)
        {
            if (name.Length is 0 or > MaxNameLength || name.AsSpan().ContainsAnyExceptInRange('!', '~') || name.Contains(',', StringComparison.Ordinal))
            {
                throw new ArgumentException("A name list entry must be 1 to 64 printable ASCII characters without commas.", nameof(names));
            }
        }

        writer.WriteString(string.Join(',', names));
    }

    /// <summary>Reads a count and checks it before anything is allocated for it.</summary>
    public static int ReadCount(this ref SshReader reader, int minimumEntrySize)
    {
        uint count = reader.ReadUInt32();
        if (count > MaxListCount || count * (long)minimumEntrySize > reader.Remaining.Length)
        {
            throw Error("a list count is over the limit or longer than the data");
        }

        return (int)count;
    }

    public static uint ReadPort(this ref SshReader reader)
    {
        uint port = reader.ReadUInt32();
        return port <= 65535 ? port : throw Error("a port number is over 65535");
    }
}
