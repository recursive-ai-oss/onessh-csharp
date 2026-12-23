using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Sends back what it receives, on loopback TCP or a Unix socket, and ends its side when the peer ends its own.</summary>
internal sealed class EchoServer : IAsyncDisposable
{
    private readonly Socket _listener;
    private readonly Task _accepting;

    private EchoServer(Socket listener)
    {
        _listener = listener;
        _accepting = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndPoint!).Port;

    public static EchoServer Tcp()
    {
        var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(64);
        return new EchoServer(listener);
    }

    public static EchoServer Unix(string path)
    {
        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(64);
        return new EchoServer(listener);
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Dispose();
        await _accepting;
    }

    /// <summary>Sends <paramref name="length"/> random bytes, ends its direction, and checks that exactly they come back.</summary>
    public static async Task RoundTripAsync(Stream stream, int length, Action completeWrites)
    {
        byte[] sent = new byte[length];
        Random.Shared.NextBytes(sent);
        using var received = new MemoryStream();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Task reading = stream.CopyToAsync(received, deadline.Token);
        await stream.WriteAsync(sent, deadline.Token);
        completeWrites();
        await reading;
        Assert.Equal(sent, received.ToArray());
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = await _listener.AcceptAsync();
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                return;
            }

            _ = EchoAsync(socket);
        }
    }

    private static async Task EchoAsync(Socket socket)
    {
        try
        {
            using (socket)
            {
                byte[] buffer = new byte[16 * 1024];
                while (await socket.ReceiveAsync(buffer) is > 0 and var count)
                {
                    for (int sent = 0; sent < count;)
                    {
                        sent += await socket.SendAsync(buffer.AsMemory(sent, count - sent));
                    }
                }

                socket.Shutdown(SocketShutdown.Send);
            }
        }
        catch (SocketException)
        {
        }
    }
}
