using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Carries one forwarded connection between its socket and its channel until both directions have ended.</summary>
internal static class ForwardRelay
{
    // What a closed channel still holds goes on to the socket for as long as the socket takes some of it within StallLimit. A full
    // socket takes more only once a good part of its buffer is free, up to about 1.5 MB on Linux, so this is long enough for a
    // reader of a few kilobytes a second. Once the relay is told to stop, all of it has StopLimit.
    private static readonly TimeSpan StallLimit = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(10);

    private const int BufferSize = 32 * 1024;

    /// <summary>Disposes the socket and closes the channel. A socket whose channel was not ended properly (a lost connection, a
    /// server that stops) is reset (see <see cref="SocketAbort"/>), so that its peer does not take a cut-off stream for a complete one.</summary>
    /// <param name="socket">The forwarded connection.</param>
    /// <param name="streams">Its channel.</param>
    /// <param name="released">Called once the socket is gone, before the channel is closed from here: a client that hears of the
    /// close may open the next one at once.</param>
    /// <param name="stop">Ends the relay.</param>
    /// <param name="time">The clock for the wait on a socket that takes nothing.</param>
    public static async Task RunAsync(
        Socket socket, SshChannelStreams streams, Action released, CancellationToken stop, TimeProvider? time = null)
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
        var delivered = new Progress();
        var network = new NetworkStream(socket, ownsSocket: false);
        Task toTarget = CopyAsync(streams.Data, network, () => socket.Shutdown(SocketShutdown.Send), delivered, cancel.Token);
        Task toClient = CopyAsync(network, streams.Data, streams.Channel.SendEof, null, cancel.Token);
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
                await DrainAsync(toTarget, delivered, time ?? TimeProvider.System, stop).ConfigureAwait(false);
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
                SocketAbort.Abort(socket);
            }

            released();
            streams.Channel.Close();
        }
    }

    private static async Task DrainAsync(Task copy, Progress delivered, TimeProvider time, CancellationToken stop)
    {
        using var stopped = new CancellationTokenSource();
        using CancellationTokenRegistration stopping = stop.Register(() => stopped.CancelAfter(StopLimit));
        while (true)
        {
            long before = delivered.Bytes;
            try
            {
                await copy.WaitAsync(StallLimit, time, stopped.Token).ConfigureAwait(false);
                return;
            }
            catch (TimeoutException) when (delivered.Bytes != before)
            {
                // Slow, but still reading.
            }
        }
    }

    private static async Task CopyAsync(Stream from, Stream to, Action end, Progress? progress, CancellationToken cancellationToken)
    {
        await Task.Yield();
        byte[] buffer = new byte[BufferSize];
        int read;
        while ((read = await from.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            await to.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            progress?.Add(read);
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

    private sealed class Progress
    {
        private long _bytes;

        public long Bytes => Interlocked.Read(ref _bytes);

        public void Add(int count) => Interlocked.Add(ref _bytes, count);
    }
}
