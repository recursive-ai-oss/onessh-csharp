using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A SOCKS5, SOCKS4a or HTTP CONNECT proxy to reach a server through: <see cref="To"/> gives what
/// <see cref="SshClientSettings.OpenTransport"/> takes. Host names go to the proxy unresolved. A password is taken as a string,
/// which stays in memory as long as the runtime keeps it; this class holds and sends its own copies as bytes.</summary>
/// <remarks><para>The proxy is told the destination's name and port, and every byte passes through it. A proxy login is sent to
/// it in the clear. SSH starts unencrypted: both sides' version texts, the algorithms they offer, the key exchange values and the
/// server's public host key can be read. The user name, the login and the sessions come after that, encrypted; sizes and timing
/// still show. A proxy can also change the bytes or answer in the server's place: the host key check is what tells it from the
/// server, and a verifier that accepts any key gives such a proxy the session, a password included.</para>
/// <para>Opening throws <see cref="SshProxyException"/> when the proxy refuses or misbehaves and
/// <see cref="SocketException"/> when it cannot be reached. <see cref="SshClientSettings.ConnectTimeout"/> bounds reaching the
/// proxy and its answer (<see cref="TimeoutException"/>). The SSH handshake and login that follow are bounded by
/// <see cref="SshLimits.AuthenticationTimeout"/> (<see cref="SshDisconnectedException"/>).</para></remarks>
public sealed class SshProxy
{
    // An HTTP answer's status line and headers.
    private const int MaxHttpHeadBytes = 16 * 1024;

    private readonly Kind _kind;
    private readonly string _proxyHost;
    private readonly int _proxyPort;
    private readonly byte[]? _userName;
    private readonly byte[]? _password;

    private SshProxy(Kind kind, string proxyHost, int proxyPort, string? userName, string? password)
    {
        ArgumentException.ThrowIfNullOrEmpty(proxyHost);
        HostAddress.Check(proxyHost);
        ArgumentOutOfRangeException.ThrowIfLessThan(proxyPort, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(proxyPort, 65535);
        if (password is not null && userName is null)
        {
            throw new ArgumentException("A proxy password needs a user name.", nameof(password));
        }

        _kind = kind;
        _proxyHost = proxyHost;
        _proxyPort = proxyPort;
        _userName = userName is null ? null : Encoding.UTF8.GetBytes(userName);
        _password = userName is null ? null : Encoding.UTF8.GetBytes(password ?? "");
    }

    private enum Kind
    {
        Socks5,
        Socks4a,
        Http,
    }

    /// <summary>A SOCKS5 proxy (RFC 1928), with a user name and password (RFC 1929) when it asks for them.</summary>
    /// <exception cref="ArgumentException">A user name or password over 255 bytes, or an empty user name.</exception>
    public static SshProxy Socks5(string proxyHost, int proxyPort = 1080, string? userName = null, string? password = null)
    {
        var proxy = new SshProxy(Kind.Socks5, proxyHost, proxyPort, userName, password);
        return proxy._userName is { Length: 0 or > 255 } || proxy._password is { Length: > 255 }
            ? throw new ArgumentException("A SOCKS5 user name has 1 to 255 bytes and a password at most 255.", nameof(userName))
            : proxy;
    }

    /// <summary>A SOCKS4a proxy. SOCKS4 has a user id and no password.</summary>
    public static SshProxy Socks4a(string proxyHost, int proxyPort = 1080, string? userId = null)
    {
        if (userId?.Contains('\0', StringComparison.Ordinal) == true)
        {
            throw new ArgumentException("A user id holds no NUL.", nameof(userId));
        }

        return new SshProxy(Kind.Socks4a, proxyHost, proxyPort, userId, password: null);
    }

    /// <summary>An HTTP proxy that allows <c>CONNECT</c> (RFC 9110 §9.3.6), with Basic authentication (RFC 7617) when a user name
    /// is given. The connection to the proxy itself is not encrypted.</summary>
    public static SshProxy HttpConnect(string proxyHost, int proxyPort, string? userName = null, string? password = null)
    {
        if (userName?.Contains(':', StringComparison.Ordinal) == true)
        {
            throw new ArgumentException("A user name for Basic authentication holds no colon.", nameof(userName));
        }

        return new SshProxy(Kind.Http, proxyHost, proxyPort, userName, password);
    }

    /// <summary>A transport to <paramref name="host"/> through this proxy, for <see cref="SshClientSettings.OpenTransport"/>.
    /// Every call of the result connects anew. The host here is where the bytes go;
    /// <see cref="SshClientSettings.Host"/> is still what the host key is checked against.</summary>
    /// <exception cref="ArgumentException">The host is not a name or address of printable ASCII, up to 255 characters.</exception>
    public Func<CancellationToken, ValueTask<Stream>> To(string host, int port = 22)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        if (host.Length > 255 || host.AsSpan().ContainsAnyExceptInRange('!', '~'))
        {
            throw new ArgumentException("The host is not a name or address of printable ASCII, up to 255 characters.", nameof(host));
        }

        host = HostAddress.Canonical(host);
        return token => ConnectAsync(host, port, token);
    }

    private async ValueTask<Stream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("A browser has no TCP sockets to reach a proxy with.");
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        NetworkStream? stream = null;
        try
        {
            await socket.ConnectAsync(_proxyHost, _proxyPort, cancellationToken).ConfigureAwait(false);
            stream = new NetworkStream(socket, ownsSocket: true);
            await (_kind switch
            {
                Kind.Socks5 => Socks5Async(stream, host, port, cancellationToken),
                Kind.Socks4a => Socks4aAsync(stream, host, port, cancellationToken),
                _ => HttpAsync(stream, host, port, cancellationToken),
            }).ConfigureAwait(false);
            return stream;
        }
        catch (Exception e)
        {
            stream?.Dispose();
            socket.Dispose();
            if (e is IOException)
            {
                throw new SshProxyException($"The proxy {_proxyHost}:{_proxyPort} ended the connection.", null, e);
            }

            throw;
        }
    }

    // Each answer is read to its exact length: the server's first bytes may follow it at once.
    private async Task Socks5Async(Stream stream, string host, int port, CancellationToken cancellationToken)
    {
        byte[] greeting = _userName is null ? [5, 1, 0] : [5, 2, 0, 2];
        await stream.WriteAsync(greeting, cancellationToken).ConfigureAwait(false);
        byte[] method = await ReadAsync(stream, 2, cancellationToken).ConfigureAwait(false);
        if (method[0] != 5)
        {
            throw Failure("is not a SOCKS5 proxy");
        }

        if (method[1] == 2 && _userName is not null)
        {
            byte[] login = [1, (byte)_userName.Length, .. _userName, (byte)_password!.Length, .. _password];
            try
            {
                await stream.WriteAsync(login, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(login);
            }

            byte[] verdict = await ReadAsync(stream, 2, cancellationToken).ConfigureAwait(false);
            if (verdict[1] != 0)
            {
                throw Failure("refused the user name and password", verdict[1]);
            }
        }
        else if (method[1] != 0)
        {
            throw Failure(_userName is null
                ? "asks for a login; give SshProxy.Socks5 a user name and password"
                : "accepts neither no login nor a user name and password", method[1]);
        }

        byte[] address;
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            address = [(byte)(literal.AddressFamily == AddressFamily.InterNetwork ? 1 : 4), .. literal.GetAddressBytes()];
        }
        else
        {
            address = [3, (byte)host.Length, .. Encoding.ASCII.GetBytes(host)];
        }

        byte[] request = [5, 1, 0, .. address, (byte)(port >> 8), (byte)port];
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        byte[] reply = await ReadAsync(stream, 4, cancellationToken).ConfigureAwait(false);
        if (reply[0] != 5)
        {
            throw Failure("is not a SOCKS5 proxy");
        }

        if (reply[1] != 0)
        {
            string why = reply[1] switch
            {
                2 => "its rules do not allow it",
                3 => "the network is unreachable",
                4 => "the host is unreachable",
                5 => "the connection was refused",
                6 => "the time to live expired",
                8 => "it does not take this kind of address",
                _ => "it failed",
            };
            throw Failure($"did not connect to {host}:{port}: {why}", reply[1]);
        }

        // The bound address and port, of no use here.
        int rest = reply[3] switch
        {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => (await ReadAsync(stream, 1, cancellationToken).ConfigureAwait(false))[0] + 2,
            _ => throw Failure("answered with an unknown address type"),
        };
        await ReadAsync(stream, rest, cancellationToken).ConfigureAwait(false);
    }

    private async Task Socks4aAsync(Stream stream, string host, int port, CancellationToken cancellationToken)
    {
        // SOCKS4a: the address 0.0.0.1 says that a name follows the user id. An IPv4 literal goes as the address.
        bool literal = IPAddress.TryParse(host, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetwork;
        byte[] address = literal ? parsed!.GetAddressBytes() : [0, 0, 0, 1];
        byte[] request =
        [
            4, 1, (byte)(port >> 8), (byte)port, .. address, .. _userName ?? [], 0,
            .. literal ? [] : (byte[])[.. Encoding.ASCII.GetBytes(host), 0],
        ];
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        byte[] reply = await ReadAsync(stream, 8, cancellationToken).ConfigureAwait(false);
        if (reply[0] != 0)
        {
            throw Failure("is not a SOCKS4 proxy");
        }

        if (reply[1] != 90)
        {
            throw Failure($"did not connect to {host}:{port}", reply[1]);
        }
    }

    private async Task HttpAsync(Stream stream, string host, int port, CancellationToken cancellationToken)
    {
        string authority = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";
        byte[] request = ConnectRequest(authority);
        try
        {
            await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request);
        }

        // One byte at a time, so that nothing of what follows the headers is taken.
        var answer = new byte[MaxHttpHeadBytes];
        int length = 0;
        while (!answer.AsSpan(0, length).EndsWith("\r\n\r\n"u8))
        {
            if (length == answer.Length)
            {
                throw Failure("sent more than 16 KiB of headers");
            }

            await stream.ReadExactlyAsync(answer.AsMemory(length, 1), cancellationToken).ConfigureAwait(false);
            length++;
            if (length == 5 && !answer.AsSpan(0, 5).SequenceEqual("HTTP/"u8))
            {
                throw Failure("is not an HTTP proxy");
            }
        }

        // RFC 9112 §4: "HTTP/1.1 200 reason".
        string status = Encoding.Latin1.GetString(answer, 0, answer.AsSpan(0, length).IndexOf((byte)'\r'));
        string[] fields = status.Split(' ', 3);
        if (fields.Length < 2 || fields[1].Length != 3 || !int.TryParse(fields[1], out int code))
        {
            throw Failure("sent a status line that cannot be read");
        }

        if (code is < 200 or > 299)
        {
            throw Failure(code == 407
                ? _userName is null ? "asks for a login; give SshProxy.HttpConnect a user name and password" : "refused the user name and password"
                : $"did not connect to {authority}: status {code}", code);
        }
    }

    // Built as bytes, so that the login is never in a string, which could not be wiped.
    private byte[] ConnectRequest(string authority)
    {
        byte[] head = Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if (_userName is null)
        {
            return [.. head, .. "\r\n"u8];
        }

        byte[] pair = [.. _userName, (byte)':', .. _password!];
        ReadOnlySpan<byte> field = "Proxy-Authorization: Basic "u8;
        var request = new byte[head.Length + field.Length + Base64.GetMaxEncodedToUtf8Length(pair.Length) + 4];
        head.CopyTo(request, 0);
        field.CopyTo(request.AsSpan(head.Length));
        int at = head.Length + field.Length;
        Base64.EncodeToUtf8(pair, request.AsSpan(at), out _, out int written);
        "\r\n\r\n"u8.CopyTo(request.AsSpan(at + written));
        CryptographicOperations.ZeroMemory(pair);
        return request;
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        var buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer;
    }

    private SshProxyException Failure(string what, int? code = null) => new($"The proxy {_proxyHost}:{_proxyPort} {what}.", code);
}
