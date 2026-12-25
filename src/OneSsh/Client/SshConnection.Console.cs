using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Client;

public sealed partial class SshConnection
{
    /// <summary>Completes when the connection has ended. It succeeds when <see cref="DisposeAsync"/> ended it, and otherwise
    /// faults with an <see cref="SshException"/>: <see cref="SshDisconnectedException"/> when the server ended the connection,
    /// the transport failed or closed, or keepalives went unanswered; <see cref="SshProtocolException"/> when the server broke
    /// the protocol or stopped reading, or a new key exchange did not finish in time, which is how a link that has gone silent
    /// can show without keepalives. Catch <see cref="SshException"/> to catch every one.</summary>
    public Task Completion => _run;

    /// <summary>Runs a command, or the user's shell, on a console and returns its exit status, as <c>ssh host command</c>
    /// does.</summary>
    /// <remarks>The console's input is sent to its end, then end of file, and output and error are written as they arrive. With
    /// a terminal request the console is in raw mode until the call ends, however it ends, and follows the window size. A server
    /// that refuses the terminal gets a warning on the console's error stream and the session without one.</remarks>
    /// <param name="console">The console; the caller owns it.</param>
    /// <param name="command">What to run; null runs the shell. Its <see cref="SshCommand.Terminal"/> is replaced by
    /// <paramref name="terminal"/>.</param>
    /// <param name="terminal">The pseudo-terminal to ask for, for example <see cref="SshConsole.CreatePtyRequest"/>; null for
    /// none.</param>
    /// <param name="cancellationToken">Ends the session.</param>
    /// <returns>The exit status, or 255 when the process ended by a signal or the server reported no status.</returns>
    /// <exception cref="SshDisconnectedException">The connection was lost.</exception>
    /// <exception cref="SshRequestRefusedException">The server refused the command or shell.</exception>
    /// <exception cref="IOException">Writing the console's output failed.</exception>
    [UnsupportedOSPlatform("browser")]
    public Task<int> RunOnConsoleAsync(
        SshConsole console, SshCommand? command = null, PtyRequest? terminal = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(console);
        return ClientShell.RunAsync(this, console, command, terminal, cancellationToken);
    }

    /// <summary>Runs a subsystem on a console and returns its exit status, as <c>ssh -s host name</c> does.</summary>
    /// <param name="console">The console; the caller owns it.</param>
    /// <param name="name">The subsystem.</param>
    /// <param name="cancellationToken">Ends the session.</param>
    /// <returns>As <see cref="RunOnConsoleAsync"/>.</returns>
    /// <exception cref="SshDisconnectedException">The connection was lost.</exception>
    /// <exception cref="SshRequestRefusedException">The server refused the subsystem.</exception>
    [UnsupportedOSPlatform("browser")]
    public Task<int> RunSubsystemOnConsoleAsync(SshConsole console, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(console);
        ArgumentException.ThrowIfNullOrEmpty(name);
        return ClientShell.RunSubsystemAsync(this, console, name, cancellationToken);
    }
}
