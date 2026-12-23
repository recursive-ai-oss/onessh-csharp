using System.Buffers;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>Moves bytes between a local socket and a channel until both directions have ended.</summary>
internal static class Relay
{
    private const int BufferSize = 32 * 1024;

    /// <summary>End of file passes through in each direction on its own. Anything else that ends a direction, a lost SSH
    /// connection included, resets the socket so that the local end cannot take it for the end of the data. Both are closed on
    /// return.</summary>
    /// <param name="socket">The local connection.</param>
    /// <param name="tunnel">The channel.</param>
    /// <param name="early">Bytes already read from the socket.</param>
    /// <param name="stop">Resets the connection.</param>
    public static async Task RunAsync(Socket socket, SshTunnelStream tunnel, ReadOnlyMemory<byte> early, CancellationToken stop)
    {
        bool clean = false;
        try
        {
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(stop);
            using var upward = CancellationTokenSource.CreateLinkedTokenSource(abort.Token);
            Task<bool> up = UpAsync(socket, tunnel, early, upward, abort);
            Task<bool> down = DownAsync(socket, tunnel, abort);
            Task both = Task.WhenAll(up, down);

            // Once the channel is closed nothing more can be sent, however long the local end stays silent.
            if (await Task.WhenAny(both, tunnel.Completion).ConfigureAwait(false) != both)
            {
                await upward.CancelAsync().ConfigureAwait(false);
            }

            await both.ConfigureAwait(false);
            // A connection lost while one side was idle is not a normal end either.
            clean = await up.ConfigureAwait(false) && await down.ConfigureAwait(false) && !tunnel.Completion.IsFaulted;
        }
        finally
        {
            if (clean)
            {
                socket.Dispose();
            }
            else
            {
                Abort(socket);
            }

            tunnel.Dispose();
        }
    }

    /// <summary>Closes a connection so that the peer sees it was cut off, not ended.</summary>
    public static void Abort(Socket socket)
    {
        try
        {
            if (socket.AddressFamily != AddressFamily.Unix)
            {
                socket.LingerState = new LingerOption(true, 0);
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
        }

        socket.Dispose();
    }

    private static async Task<bool> UpAsync(
        Socket socket, SshTunnelStream tunnel, ReadOnlyMemory<byte> early, CancellationTokenSource upward, CancellationTokenSource abort)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            if (!early.IsEmpty)
            {
                await tunnel.WriteAsync(early, upward.Token).ConfigureAwait(false);
            }

            while (true)
            {
                int count = await socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, upward.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    tunnel.CompleteWrites();
                    return true;
                }

                await tunnel.WriteAsync(buffer.AsMemory(0, count), upward.Token).ConfigureAwait(false);
            }
        }
        catch (IOException)
        {
            // The server closed the channel; what it sent is still to be delivered.
            return true;
        }
        catch (OperationCanceledException) when (!abort.IsCancellationRequested)
        {
            return true;
        }
        catch (Exception ex) when (ex is SocketException or SshException or OperationCanceledException or ObjectDisposedException)
        {
            await abort.CancelAsync().ConfigureAwait(false);
            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<bool> DownAsync(Socket socket, SshTunnelStream tunnel, CancellationTokenSource abort)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            while (true)
            {
                int count = await tunnel.ReadAsync(buffer.AsMemory(), abort.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    socket.Shutdown(SocketShutdown.Send);
                    return true;
                }

                for (int sent = 0; sent < count;)
                {
                    sent += await socket.SendAsync(buffer.AsMemory(sent, count - sent), SocketFlags.None, abort.Token).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (ex is SocketException or SshException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            await abort.CancelAsync().ConfigureAwait(false);
            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
