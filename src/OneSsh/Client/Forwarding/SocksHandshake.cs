using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace RecursiveAI.OneSsh.Client.Forwarding;

internal enum SocksStep
{
    /// <summary>The bytes so far are the start of a message.</summary>
    NeedMore,

    /// <summary>Send <see cref="SocksResult.Reply"/> and read on.</summary>
    Reply,

    /// <summary>Connect to <see cref="SocksResult.Host"/>.</summary>
    Connect,

    /// <summary>Send <see cref="SocksResult.Reply"/>, which may be empty, and close.</summary>
    Refuse,
}

internal readonly record struct SocksResult(SocksStep Step, int Consumed = 0, byte[]? Reply = null, string? Host = null, int Port = 0);

/// <summary>
/// The proxy's side of SOCKS 4, 4a and 5 (RFC 1928) for the CONNECT command without authentication. It reads bytes and says what
/// to do; it does no I/O. Names are not resolved here: they go to the SSH server as sent.
/// </summary>
internal sealed class SocksHandshake
{
    /// <summary>No message the handshake accepts is longer: SOCKS4a with a user id and a name of 255 bytes each.</summary>
    public const int MaxMessageLength = 8 + (MaxStringLength + 1) * 2;

    private const int MaxStringLength = 255;
    private const byte Connect = 1;

    private bool _greeted;

    /// <summary>0 until the first byte is read.</summary>
    public int Version { get; private set; }

    /// <summary>Looks at the unconsumed bytes received so far. The caller drops <see cref="SocksResult.Consumed"/> bytes before the
    /// next call. Not called again after <see cref="SocksStep.Connect"/> or <see cref="SocksStep.Refuse"/>.</summary>
    public SocksResult Read(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty)
        {
            return new(SocksStep.NeedMore);
        }

        if (Version == 0)
        {
            if (input[0] is not (4 or 5))
            {
                return new(SocksStep.Refuse, Reply: []);
            }

            Version = input[0];
        }

        return Version == 4 ? ReadVersion4(input) : _greeted ? ReadRequest5(input) : ReadGreeting5(input);
    }

    /// <summary>The answer to the CONNECT request: success when <paramref name="failure"/> is null.</summary>
    public byte[] Answer(SshChannelOpenFailureReason? failure)
    {
        if (Version == 4)
        {
            return Answer4(failure is null);
        }

        // RFC 1928 section 6: 1 general failure, 2 not allowed by ruleset, 5 connection refused.
        return Answer5(failure switch
        {
            null => 0,
            SshChannelOpenFailureReason.AdministrativelyProhibited => 2,
            SshChannelOpenFailureReason.ConnectFailed => 5,
            _ => 1,
        });
    }

    private static byte[] Answer4(bool granted) => [0, (byte)(granted ? 90 : 91), 0, 0, 0, 0, 0, 0];

    // The bound address is the SSH server's business; all zeros is what a proxy that does not know it says.
    private static byte[] Answer5(byte code) => [5, code, 0, 1, 0, 0, 0, 0, 0, 0];

    private SocksResult ReadGreeting5(ReadOnlySpan<byte> input)
    {
        if (input.Length < 2 || input.Length < 2 + input[1])
        {
            return new(SocksStep.NeedMore);
        }

        if (!input.Slice(2, input[1]).Contains((byte)0))
        {
            // RFC 1928 section 3: none of the offered methods is acceptable.
            return new(SocksStep.Refuse, Reply: [5, 0xFF]);
        }

        _greeted = true;
        return new(SocksStep.Reply, 2 + input[1], [5, 0]);
    }

    private static SocksResult ReadRequest5(ReadOnlySpan<byte> input)
    {
        if (input.Length < 5)
        {
            return new(SocksStep.NeedMore);
        }

        if (input[0] != 5 || input[2] != 0)
        {
            return new(SocksStep.Refuse, Reply: Answer5(1));
        }

        if (input[1] != Connect)
        {
            return new(SocksStep.Refuse, Reply: Answer5(7));
        }

        (int start, int length) = input[3] switch
        {
            1 => (4, 4),
            3 => (5, input[4]),
            4 => (4, 16),
            _ => (0, -1),
        };
        if (length < 0)
        {
            return new(SocksStep.Refuse, Reply: Answer5(8));
        }

        int end = start + length + 2;
        if (input.Length < end)
        {
            return new(SocksStep.NeedMore);
        }

        ReadOnlySpan<byte> address = input.Slice(start, length);
        string? host = input[3] == 3 ? Name(address) : new IPAddress(address).ToString();
        int port = BinaryPrimitives.ReadUInt16BigEndian(input[(end - 2)..]);
        return host is null || port == 0
            ? new(SocksStep.Refuse, Reply: Answer5(1))
            : new(SocksStep.Connect, end, Host: host, Port: port);
    }

    private static SocksResult ReadVersion4(ReadOnlySpan<byte> input)
    {
        if (input.Length < 9)
        {
            return new(SocksStep.NeedMore);
        }

        var refused = new SocksResult(SocksStep.Refuse, Reply: Answer4(false));
        if (input[1] != Connect)
        {
            return refused;
        }

        // The user id is read and ignored.
        int user = input[8..].IndexOf((byte)0);
        if (user < 0)
        {
            return input.Length - 8 > MaxStringLength ? refused : new(SocksStep.NeedMore);
        }

        if (user > MaxStringLength)
        {
            return refused;
        }

        int end = 8 + user + 1;
        string? host;

        // SOCKS4a: an address 0.0.0.x with x not zero says a name follows the user id.
        if (input[4] == 0 && input[5] == 0 && input[6] == 0 && input[7] != 0)
        {
            int name = input[end..].IndexOf((byte)0);
            if (name < 0)
            {
                return input.Length - end > MaxStringLength ? refused : new(SocksStep.NeedMore);
            }

            host = name > MaxStringLength ? null : Name(input.Slice(end, name));
            end += name + 1;
        }
        else
        {
            host = new IPAddress(input.Slice(4, 4)).ToString();
        }

        int port = BinaryPrimitives.ReadUInt16BigEndian(input[2..]);
        return host is null || port == 0 ? refused : new(SocksStep.Connect, end, Host: host, Port: port);
    }

    /// <summary>A host name of printable ASCII without spaces, or null.</summary>
    private static string? Name(ReadOnlySpan<byte> bytes) =>
        bytes.IsEmpty || bytes.ContainsAnyExceptInRange((byte)0x21, (byte)0x7E) ? null : Encoding.ASCII.GetString(bytes);
}
