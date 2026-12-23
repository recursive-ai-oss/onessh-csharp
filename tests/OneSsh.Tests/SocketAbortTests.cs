using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

public class SocketAbortTests
{
    /// <summary>What a peer reads from a cut connection: the end of the stream on Apple systems, a reset elsewhere.</summary>
    internal static async Task AssertCutAsync(Socket peer, Task<int>? read = null)
    {
        read ??= peer.ReceiveAsync(new byte[16]);
        if (OperatingSystem.IsMacOS())
        {
            Assert.Equal(0, await read.WaitAsync(TimeSpan.FromSeconds(30)));
        }
        else
        {
            await Assert.ThrowsAsync<SocketException>(() => read.WaitAsync(TimeSpan.FromSeconds(30)));
        }
    }

    // Many times over: a peer that misses the end does so once in some dozens of connections.
    [Fact]
    public async Task APeerThatIsReadingAlwaysSeesTheCut()
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen();
        for (int i = 0; i < 1000; i++)
        {
            using var peer = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Task<Socket> accepting = listener.AcceptAsync();
            await peer.ConnectAsync(listener.LocalEndPoint!);
            Socket near = await accepting;
            Task<int> read = peer.ReceiveAsync(new byte[16]);

            // Sometimes at once, sometimes once the read is surely waiting.
            if (i % 2 == 0)
            {
                await Task.Yield();
            }

            SocketAbort.Abort(near);
            await AssertCutAsync(peer, read);
        }
    }
}
