using System.Text;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A shell on a console: what <see cref="SshConnection.ShellAsync(CancellationToken)"/> does.</summary>
internal static class ClientShell
{
    // What ssh exits with when the shell did not report a status of its own.
    private const int NoStatus = 255;
    private const int BufferSize = 32 * 1024;

    public static Task<int> RunAsync(SshConnection connection, SshConsole console, CancellationToken cancellationToken) =>
        RunAsync(connection, console, command: null, console.CreatePtyRequest(), cancellationToken);

    public static Task<int> RunAsync(
        SshConnection connection, SshConsole console, SshCommand? command, PtyRequest? terminal, CancellationToken cancellationToken) =>
        AttachAsync(console, terminal, wanted => command is null
            ? connection.OpenShellAsync(wanted, environment: null, cancellationToken)
            : connection.ExecuteAsync(command with { Terminal = wanted }, cancellationToken), cancellationToken);

    public static Task<int> RunSubsystemAsync(SshConnection connection, SshConsole console, string name, CancellationToken cancellationToken) =>
        AttachAsync(console, terminal: null, _ => connection.OpenSubsystemAsync(name, cancellationToken), cancellationToken);

    private static async Task<int> AttachAsync(
        SshConsole console, PtyRequest? terminal, Func<PtyRequest?, Task<SshSession>> start, CancellationToken cancellationToken)
    {

        SshSession session;
        try
        {
            session = await start(terminal).ConfigureAwait(false);
        }
        catch (SshRequestRefusedException refused) when (terminal is not null && refused.RequestType == terminal.RequestType)
        {
            // A restricted account may run its shell without a terminal; ssh warns and goes on.
            console.Error.Write(Encoding.UTF8.GetBytes("The server refused a pseudo-terminal.\r\n"));
            terminal = null;
            session = await start(terminal).ConfigureAwait(false);
        }

        await using (session.ConfigureAwait(false))
        {
            void Resize(SshTerminalSize size) => _ = ResizeAsync(session, size);

            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task? input = null;
            try
            {
                if (terminal is not null)
                {
                    console.EnterRawMode(cancellationToken);
                    console.SizeChanged += Resize;

                    // A change between the request and the subscription would otherwise be missed.
                    if (console.Size is { } size && (size.Columns != terminal.Columns || size.Rows != terminal.Rows))
                    {
                        Resize(size);
                    }
                }

                input = CopyInputAsync(console.Input, session.StandardInput, stop.Token);
                Task output = CopyOutputAsync(session.StandardOutput, console.Output, stop.Token);
                Task error = CopyOutputAsync(session.StandardError, console.Error, stop.Token);
                Task first = await Task.WhenAny(output, error).ConfigureAwait(false);
                if (!first.IsCompletedSuccessfully)
                {
                    await stop.CancelAsync().ConfigureAwait(false);
                }

                await ((Task)Task.WhenAll(output, error)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                cancellationToken.ThrowIfCancellationRequested();

                // The failure that stopped the other copy, not that copy's cancellation.
                await (first.IsCompletedSuccessfully ? Task.WhenAll(output, error) : first).ConfigureAwait(false);
                SshExit exit = await session.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                return exit.Status ?? NoStatus;
            }
            finally
            {
                console.SizeChanged -= Resize;
                await stop.CancelAsync().ConfigureAwait(false);

                // A read that ignores cancellation must not keep the shell's caller.
                _ = input?.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                console.Restore();
            }
        }
    }

    private static async Task ResizeAsync(SshSession session, SshTerminalSize size)
    {
        try
        {
            await session.ResizeAsync((int)size.Columns, (int)size.Rows).ConfigureAwait(false);
        }
        catch (Exception e) when (e is SshException or ObjectDisposedException or ArgumentException)
        {
            // The session is ending, which the copies report.
        }
    }

    /// <summary>Sends the console's input, then end of file. It never fails the shell: a lost connection shows on the
    /// output.</summary>
    private static async Task CopyInputAsync(Stream from, Stream to, CancellationToken cancellationToken)
    {
        await Task.Yield();
        byte[] buffer = new byte[BufferSize];
        while (true)
        {
            int read;
            try
            {
                read = await from.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException)
            {
                read = 0;
            }

            try
            {
                if (read == 0)
                {
                    await to.DisposeAsync().ConfigureAwait(false);
                    return;
                }

                await to.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or SshException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private static async Task CopyOutputAsync(Stream from, Stream to, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[BufferSize];
        int read;
        while ((read = await from.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            // A console write cannot be interrupted, so cancellation leaves it behind.
            await to.WriteAsync(buffer.AsMemory(0, read), CancellationToken.None).AsTask().WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
