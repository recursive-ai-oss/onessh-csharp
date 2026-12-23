namespace RecursiveAI.OneSsh.Terminal;

/// <summary>Connects a process to the three streams of a session.</summary>
public static class SshProcessCopy
{
    private const int BufferSize = 32 * 1024;

    /// <summary>
    /// Copies <paramref name="input"/> to the process and the process's output to <paramref name="output"/> and
    /// <paramref name="error"/> until both outputs end and the process exits, then returns how it ended. End of input ends the
    /// process's input. The caller still disposes the process, which is also how a failed or cancelled copy stops it.
    /// </summary>
    /// <remarks>The outputs end at the latest <see cref="SshProcessBackendOptions.OutputDrainTimeout"/> after the exit, so a background
    /// command holding them open does not keep the session. A process that closes its outputs and keeps running keeps it until it
    /// exits or <paramref name="cancellationToken"/> is cancelled.</remarks>
    public static async Task<SshProcessExit> CopyStreamsAsync(
        this ISshProcess process, Stream input, Stream output, Stream error, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var stopInput = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        Task inputCopy = CopyInputAsync(input, process.StandardInput, stopInput.Token);
        try
        {
            Task outputCopy = CopyAsync(process.StandardOutput, output, stop.Token);
            Task errorCopy = CopyAsync(process.StandardError, error, stop.Token);
            Task first = await Task.WhenAny(outputCopy, errorCopy).ConfigureAwait(false);
            if (!first.IsCompletedSuccessfully)
            {
                await stop.CancelAsync().ConfigureAwait(false);
            }

            await Task.WhenAll(outputCopy, errorCopy).ConfigureAwait(false);
            return await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await stopInput.CancelAsync().ConfigureAwait(false);

            // A stream that ignores cancellation must not keep the session: its copy is left behind and its failure observed.
            _ = inputCopy.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }

    private static async Task CopyAsync(Stream from, Stream to, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[BufferSize];
        int read;
        while ((read = await from.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            await to.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            await to.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task CopyInputAsync(Stream from, Stream to, CancellationToken cancellationToken)
    {
        // The first read may complete synchronously on a blocking stream; do not hold up the outputs for it.
        await Task.Yield();
        await CopyAsync(from, to, cancellationToken).ConfigureAwait(false);
        await to.DisposeAsync().ConfigureAwait(false);
    }
}
