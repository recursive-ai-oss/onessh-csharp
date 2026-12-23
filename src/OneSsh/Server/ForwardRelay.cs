using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Carries one forwarded connection between its socket and its channel until both directions have ended.</summary>
internal static class ForwardRelay
{
    // How long what a closed channel still holds may take to reach a socket that reads slowly.
    private static readonly TimeSpan CloseDrain = TimeSpan.FromSeconds(10);

    private const int BufferSize = 32 * 1024;

    /// <summary>Disposes the socket and closes the channel. A socket whose channel was not ended properly (a lost connection, a
    /// server that stops) is reset, so that its peer never takes a cut-off stream for a complete one.</summary>
    /// <param name="socket">The forwarded connection.</param>
    /// <param name="streams">Its channel.</param>
    /// <param name="released">Called once the socket is gone, before the channel is closed from here: a client that hears of the
    /// close may open the next one at once.</param>
    /// <param name="stop">Ends the relay.</param>
    public static async Task RunAsync(Socket socket, SshChannelStreams streams, Action released, CancellationToken stop)
    {
        using var cancel = new CancellationTokenSource();

        // A channel the client closed properly still has its last bytes to deliver, whatever happens to the connection next.
        using CancellationTokenRegistration stopping = stop.Register(() =>
        {
            if (!streams.Completion.IsCompletedSuccessfully)
            {
                cancel.Cancel();
            }
        });

        bool complete = false;
        var network = new NetworkStream(socket, ownsSocket: false);
        Task toTarget = CopyAsync(streams.Data, network, () => socket.Shutdown(SocketShutdown.Send), cancel.Token);
        Task toClient = CopyAsync(network, streams.Data, streams.Channel.SendEof, cancel.Token);
        try
        {
            var pending = new List<Task> { toTarget, toClient };
            while (pending.Count > 0 && !streams.Completion.IsCompleted)
            {
                Task done = await Task.WhenAny([.. pending, streams.Completion]).ConfigureAwait(false);
                if (done != streams.Completion)
                {
                    // A write to a channel the client has just closed fails; that is its close, not an error.
                    if (!(done == toClient && streams.Completion.IsCompletedSuccessfully))
                    {
                        await done.ConfigureAwait(false);
                    }

                    pending.Remove(done);
                }
            }

            if (streams.Completion.IsCompleted)
            {
                await streams.Completion.ConfigureAwait(false);
                await toTarget.WaitAsync(CloseDrain, CancellationToken.None).ConfigureAwait(false);
            }

            complete = true;
        }
        catch (Exception)
        {
            // Either side failing ends both.
        }
        finally
        {
            // The copies end before the socket is disposed: disposing one with an operation in progress resets it.
            await cancel.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(toTarget, toClient).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await network.DisposeAsync().ConfigureAwait(false);
            if (complete)
            {
                socket.Dispose();
            }
            else
            {
                Abort(socket);
            }

            released();
            streams.Channel.Close();
        }
    }

    /// <summary>Closes with a reset where the socket has one.</summary>
    public static void Abort(Socket socket)
    {
        try
        {
            if (socket.AddressFamily != AddressFamily.Unix)
            {
                socket.LingerState = new LingerOption(true, 0);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
        }

        socket.Dispose();
    }

    private static async Task CopyAsync(Stream from, Stream to, Action end, CancellationToken cancellationToken)
    {
        await Task.Yield();
        byte[] buffer = new byte[BufferSize];
        int read;
        while ((read = await from.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            await to.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        try
        {
            end();
        }
        catch (SocketException)
        {
            // The peer is already gone; there is no one to tell.
        }
    }
}
