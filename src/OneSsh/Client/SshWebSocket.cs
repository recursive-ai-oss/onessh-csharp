using System.Net.WebSockets;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A transport over a WebSocket (RFC 6455): SSH bytes travel in binary messages, whose boundaries mean nothing, to a proxy
/// that relays them to the server's TCP port. It is how the client runs in a browser. SSH runs end to end, so the proxy sees only
/// ciphertext; the host key check is what proves the other end is the server.
/// <para>The stream is asynchronous only. A WebSocket closed normally (status 1000, or none) reads as the end of the stream; any
/// other close, and a connection that drops, throw <see cref="IOException"/>. Either way an SSH session that had not ended is
/// reported as a lost connection.</para></summary>
public static class SshWebSocket
{
    /// <summary>The default limit on received bytes waiting to be read in a browser: 64 MiB.</summary>
    public const int DefaultMaxBufferedBytes = 64 * 1024 * 1024;

    /// <summary>For <see cref="SshClientSettings.OpenTransport"/>: each connection opens a WebSocket to <paramref name="uri"/>.
    /// <see cref="SshClientSettings.Host"/> stays the SSH server's name, which host key verification is about.</summary>
    /// <param name="uri">An absolute <c>ws</c> or <c>wss</c> address. The host key check protects the session even over
    /// <c>ws</c>, but whatever is in the address, such as an access token, then travels in the clear.</param>
    /// <param name="configure">Sets options of the socket before it connects, such as a subprotocol. A browser supports few of
    /// them.</param>
    /// <param name="maxBufferedBytes">In a browser, which receives whatever is sent whether or not it is read, the connection
    /// is dropped when more than this many received bytes wait to be read. Elsewhere it has no effect: the socket is only read
    /// as fast as its data is consumed. It must exceed what the channel windows let a server send.</param>
    /// <returns>The opener. It throws <see cref="IOException"/> when the WebSocket cannot be opened.</returns>
    /// <exception cref="ArgumentException">The address is not an absolute <c>ws</c> or <c>wss</c> one.</exception>
    public static Func<CancellationToken, ValueTask<Stream>> Transport(
        Uri uri, Action<ClientWebSocketOptions>? configure = null, int maxBufferedBytes = DefaultMaxBufferedBytes)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBufferedBytes);
        if (!uri.IsAbsoluteUri || (uri.Scheme != Uri.UriSchemeWs && uri.Scheme != Uri.UriSchemeWss))
        {
            throw new ArgumentException("The address of a WebSocket transport is an absolute ws or wss URI.", nameof(uri));
        }

        return async cancellationToken =>
        {
            var socket = new ClientWebSocket();
            try
            {
                configure?.Invoke(socket.Options);
                await socket.ConnectAsync(uri, cancellationToken).ConfigureAwait(false);
            }
            catch (WebSocketException ex)
            {
                socket.Dispose();
                cancellationToken.ThrowIfCancellationRequested();

                // Without the path and query, which may carry a token.
                throw new IOException($"The WebSocket to {uri.Scheme}://{uri.Authority} cannot be opened.", ex);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

            return ToStream(socket, maxBufferedBytes);
        };
    }

    /// <summary>An open WebSocket, opened by other means, as a transport for
    /// <see cref="SshConnection.ConnectAsync(Stream, SshClientSettings, CancellationToken)"/>. The stream owns the socket: nothing
    /// else may send or receive on it, and disposing the stream closes and disposes it.</summary>
    /// <param name="webSocket">The connected socket.</param>
    /// <param name="maxBufferedBytes">As for <see cref="Transport"/>.</param>
    public static Stream ToStream(WebSocket webSocket, int maxBufferedBytes = DefaultMaxBufferedBytes)
    {
        ArgumentNullException.ThrowIfNull(webSocket);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBufferedBytes);
        return new WebSocketTransport(webSocket, OperatingSystem.IsBrowser(), maxBufferedBytes);
    }
}
