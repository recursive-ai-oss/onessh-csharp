using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Client.Forwarding;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh;

/// <summary>
/// SSH in one call. These calls read the environment the way <c>ssh</c> does: <c>.ssh/config</c> in the home directory
/// (<c>HOME</c>, else the user profile) and the system's <c>ssh_config</c>, and the identity and <c>known_hosts</c> files they name.
/// An unknown host key is refused unless the configuration says to accept new ones; a changed one is always refused. A
/// <c>Match exec</c> in those files runs its command. Keys held by the ssh-agent (<c>IdentityAgent</c>, else
/// <c>SSH_AUTH_SOCK</c>) are offered as <c>ssh</c> offers them, as are those of a <c>PKCS11Provider</c>'s tokens. Passphrases,
/// PINs and passwords are asked of the program <c>SSH_ASKPASS</c> names when <c>ssh</c> would run it; without one, an identity
/// file that needs a passphrase is used only through the agent. That program is never asked about an unknown host key.
/// </summary>
/// <remarks>
/// <para>Every <c>destination</c> argument is <c>[user@]host</c> or <c>ssh://[user@]host[:port]</c>, as ssh(1) documents them,
/// with an IPv6 address in brackets in the URI form. The host may be a <c>ssh_config</c> alias. A user or port given in the
/// destination wins over the configuration. A URI with a path, query or fragment is refused with an
/// <see cref="ArgumentException"/>.</para>
/// <para>A call throws <see cref="SshConfigurationException"/>, naming the file and line, when the configuration cannot be used or
/// asks for something this library does not do (for example <c>Tunnel</c>).</para>
/// <para>A command or a shell follows the configuration's <c>RemoteCommand</c>, <c>RequestTTY</c>, <c>SessionType</c> and
/// <c>StdinNull</c> as <c>ssh</c> does. A library cannot go to the background: <c>ForkAfterAuthentication</c> only stops input
/// being read. A <c>LocalCommand</c> runs once connected under <c>PermitLocalCommand yes</c>, with no input, and never for
/// copies.</para>
/// <para>The forwardings of the configuration are set up on the connection and end with it, except by the upload and download
/// calls, as <c>scp</c> sets up none. One that cannot be made is passed over, and listed in <see cref="SshConnection.FailedForwardings"/>, unless
/// <c>ExitOnForwardFailure</c> is set.</para>
/// </remarks>
[UnsupportedOSPlatform("browser")]
public static class Ssh
{
    /// <summary>Connects and authenticates as the configuration says for <paramref name="destination"/>.</summary>
    public static Task<SshConnection> ConnectAsync(string destination, CancellationToken cancellationToken = default) =>
        ConnectAsync(destination, SshEnvironment.Process, command: null, cancellationToken);

    /// <summary>Runs a command over a connection of its own. A non-zero exit is a result, not an exception.</summary>
    public static async Task<SshResult> RunAsync(string destination, string command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        await using SshConnection connection = await ConnectAsync(destination, SshEnvironment.Process, command, cancellationToken).ConfigureAwait(false);
        return await connection.RunAsync(command, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Runs a command and yields its output lines; see <see cref="SshConnection.RunLinesAsync"/>. Unless the command
    /// exits with status zero, this throws <see cref="SshExitException"/> after the last line; stopping the enumeration early
    /// raises nothing.</summary>
    /// <exception cref="SshExitException">The command did not succeed, or did not say whether it did.</exception>
    public static async IAsyncEnumerable<string> RunLinesAsync(string destination, string command, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        await using SshConnection connection = await ConnectAsync(destination, SshEnvironment.Process, command, cancellationToken).ConfigureAwait(false);
        await foreach (string line in connection.RunLinesAsync(command, cancellationToken).ConfigureAwait(false))
        {
            yield return line;
        }
    }

    // The command, when the call has one, is what "Match command" and "Match sessiontype" are judged by.
    internal static async Task<SshConnection> ConnectAsync(
        string destination, SshEnvironment environment, string? command, CancellationToken cancellationToken)
    {
        (SshConnection connection, SshHostConfiguration host) =
            await OpenAsync(destination, environment, command, carriesOnly: false, cancellationToken).ConfigureAwait(false);
        try
        {
            await ConfigForwards.StartAsync(connection, host, cancellationToken).ConfigureAwait(false);
            await LocalCommand.RunAsync(host, environment.Shell, inheritInput: false, cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // Connects without setting up the configuration's forwardings. A connection that only carries, to copy files, gets none.
    private static async Task<(SshConnection Connection, SshHostConfiguration Host)> OpenAsync(
        string destination, SshEnvironment environment, string? command, bool carriesOnly, CancellationToken cancellationToken)
    {
        SshDestination parsed = SshDestination.Parse(destination);
        SshHostConfiguration host = await environment.ResolveAsync(parsed, command, cancellationToken).ConfigureAwait(false);
        // The calls run a LocalCommand themselves.
        ConfigConnection.Check(host, carriesOnly, appliesSession: true);

        var keys = new List<SshPublicKeyCredential>();
        try
        {
            SshClientSettings settings = await environment.SettingsAsync(host, keys, cancellationToken).ConfigureAwait(false);
            return (await SshConnection.ConnectAsync(settings, cancellationToken).ConfigureAwait(false), host);
        }
        finally
        {
            // Keys are needed only to authenticate.
            foreach (SshPublicKeyCredential credential in keys)
            {
                (credential.SigningKey as IDisposable)?.Dispose();
            }
        }
    }

    /// <summary>Runs a shell on the console over a connection of its own and returns its exit status; see
    /// <see cref="SshConnection.ShellAsync(CancellationToken)"/>.</summary>
    public static async Task<int> ShellAsync(string destination, CancellationToken cancellationToken = default)
    {
        await using SshConnection connection = await ConnectAsync(destination, cancellationToken).ConfigureAwait(false);
        return await connection.ShellAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Uploads a file, or a directory tree when <paramref name="recursive"/> is set, over a connection of its own with
    /// the classic scp protocol; see <see cref="SshConnection.UploadAsync(string, string, ScpOptions?, CancellationToken)"/>.</summary>
    public static async Task UploadAsync(string destination, string localPath, string remotePath, bool recursive = false, CancellationToken cancellationToken = default)
    {
        await using SshConnection connection = (await OpenAsync(destination, SshEnvironment.Process, command: null, carriesOnly: true, cancellationToken).ConfigureAwait(false)).Connection;
        await connection.UploadAsync(localPath, remotePath, new ScpOptions { Recursive = recursive }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Downloads a file, or a directory tree when <paramref name="recursive"/> is set, over a connection of its own with
    /// the classic scp protocol; see <see cref="SshConnection.DownloadAsync(string, string, ScpOptions?, CancellationToken)"/>.</summary>
    public static async Task DownloadAsync(string destination, string remotePath, string localPath, bool recursive = false, CancellationToken cancellationToken = default)
    {
        await using SshConnection connection = (await OpenAsync(destination, SshEnvironment.Process, command: null, carriesOnly: true, cancellationToken).ConfigureAwait(false)).Connection;
        await connection.DownloadAsync(remotePath, localPath, new ScpOptions { Recursive = recursive }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Forwards a local address through a connection of its own; disposing the result also disconnects. See
    /// <see cref="SshConnection.ForwardLocalAsync(EndPoint, string, int, CancellationToken)"/>.</summary>
    public static Task<SshForward> ForwardLocalAsync(string destination, EndPoint listen, string host, int port, CancellationToken cancellationToken = default) =>
        ForwardAsync(destination, connection => connection.ForwardLocalAsync(listen, host, port, cancellationToken), cancellationToken);

    /// <summary>Forwards a port of the server; disposing the result also disconnects. See
    /// <see cref="SshConnection.ForwardRemoteAsync(string, int, string, int, CancellationToken)"/>.</summary>
    public static Task<SshForward> ForwardRemoteAsync(string destination, string bindAddress, int bindPort, string host, int port, CancellationToken cancellationToken = default) =>
        ForwardAsync(destination, connection => connection.ForwardRemoteAsync(bindAddress, bindPort, host, port, cancellationToken), cancellationToken);

    /// <summary>Runs a SOCKS proxy on the server that connects from here; disposing the result also disconnects. See
    /// <see cref="SshConnection.ForwardRemoteDynamicAsync"/>.</summary>
    public static Task<SshForward> ForwardRemoteDynamicAsync(string destination, string bindAddress, int bindPort, IReadOnlyList<string>? permittedDestinations = null, CancellationToken cancellationToken = default) =>
        ForwardAsync(destination, connection => connection.ForwardRemoteDynamicAsync(bindAddress, bindPort, permittedDestinations, cancellationToken), cancellationToken);

    /// <summary>Runs a SOCKS proxy through the server; disposing the result also disconnects. See
    /// <see cref="SshConnection.ForwardDynamicAsync"/>.</summary>
    public static Task<SshForward> ForwardDynamicAsync(string destination, EndPoint listen, CancellationToken cancellationToken = default) =>
        ForwardAsync(destination, connection => connection.ForwardDynamicAsync(listen, cancellationToken), cancellationToken);

    private static Task<SshForward> ForwardAsync(
        string destination, Func<SshConnection, Task<SshForward>> forward, CancellationToken cancellationToken) =>
        ForwardAsync(destination, SshEnvironment.Process, forward, cancellationToken);

    internal static async Task<SshForward> ForwardAsync(
        string destination, SshEnvironment environment, Func<SshConnection, Task<SshForward>> forward, CancellationToken cancellationToken)
    {
        (SshConnection connection, SshHostConfiguration host) =
            await OpenAsync(destination, environment, command: null, carriesOnly: false, cancellationToken).ConfigureAwait(false);
        try
        {
            // The forwarding asked for comes first, so it is the file's that loses a port both want.
            var asked = (Forward)await forward(connection).ConfigureAwait(false);
            await ConfigForwards.StartAsync(connection, host, cancellationToken).ConfigureAwait(false);
            await LocalCommand.RunAsync(host, environment.Shell, inheritInput: false, cancellationToken).ConfigureAwait(false);
            return asked.Owning(connection);
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
