using System.Threading;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Session handlers that come with the library.</summary>
public static class SshSessionHandlers
{
    /// <summary>
    /// Runs a session's shell or command as a process of <paramref name="backend"/> (default: <see cref="SshProcessBackend"/>, which
    /// runs it as the user of the server's process), on a pseudo-terminal when the session has one. Window changes and signals reach
    /// the process, an exit by signal is reported as one, and closing the channel or losing the connection ends what the session
    /// started.
    /// <para>The process gets the backend's base environment, the variables of the policy and of the server, and those the client set
    /// and the policy accepts, which replace none of the others. An accepted variable such as <c>LD_PRELOAD</c> or <c>BASH_ENV</c>
    /// lets the client run its own code, also under a forced command.</para>
    /// </summary>
    public static SshSessionHandler Process(ISshProcessBackend? backend = null)
    {
        ISshProcessBackend processes = backend ?? new SshProcessBackend();
        return (session, cancellationToken) => RunAsync(processes, session, cancellationToken);
    }

    private static async Task<int> RunAsync(ISshProcessBackend backend, SshSessionContext session, CancellationToken cancellationToken)
    {
        var server = new Dictionary<string, string>(StringComparer.Ordinal);
        var client = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach ((string name, string value) in session.Environment)
        {
            (session.ClientVariables.Contains(name) ? client : server)[name] = value;
        }

        var request = new SshProcessRequest
        {
            Command = session.CommandBytes,
            Terminal = session.Terminal,
            Environment = server,
            ClientEnvironment = client,
        };
        await using ISshProcess process = await backend.StartAsync(request, cancellationToken).ConfigureAwait(false);
        int id = process.Id;
        session.ProcessAudit?.Invoke(id, null, false);
        SshProcessExit? exit = null;
        try
        {
            session.WindowChanged += Resize;
            session.SignalReceived += Signal;
            exit = await process.CopyStreamsAsync(session.StandardInput, session.StandardOutput, session.StandardError, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            session.WindowChanged -= Resize;
            session.SignalReceived -= Signal;
            session.ProcessAudit?.Invoke(id, exit, true);
        }

        if (exit.Signal is { } signal)
        {
            session.ReportExitSignal(signal, exit.CoreDumped);
        }

        return unchecked((int)(exit.ExitStatus ?? 255));

        void Resize(WindowChangeRequest size) => process.Resize(new SshTerminalSize(size.Columns, size.Rows, size.WidthPixels, size.HeightPixels));

        // A break is not a signal and there is no serial line to send it on: the process refuses the name.
        void Signal(string name) => process.Signal(name);
    }
}
