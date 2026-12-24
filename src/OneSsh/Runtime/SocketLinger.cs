using System.Buffers;
using System.Net.Sockets;
using System.Threading;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>Ends an SSH connection's socket so that the last message sent on it, the disconnect above all, can arrive. Closing a
/// TCP socket while something the peer sent is still unread makes the system send a reset, which drops what is still on its way
/// out, and on some systems what the peer had received and not read.</summary>
internal static class SocketLinger
{
    // How long, and how much, is read and dropped while waiting for the peer to close. A peer that goes on longer is cut.
    private static readonly TimeSpan Longest = TimeSpan.FromSeconds(1);
    private const int Most = 4 * 1024 * 1024;

    /// <summary>Ends the sending side, then reads and drops what comes until the peer ends its side. Returns at once when it
    /// already has, or the socket failed. The socket is left for the caller to close.</summary>
    public static async Task DrainAsync(Socket socket)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            socket.Shutdown(SocketShutdown.Send);
            using var deadline = new CancellationTokenSource(Longest);
            int read;
            for (int left = Most; left > 0; left -= read)
            {
                read = await socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, deadline.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // Gone already, or not going to close.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
