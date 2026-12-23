using System.Collections.Immutable;
using System.Runtime.Versioning;
using System.Text;
using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Client;

public sealed partial class SshConnection
{
    // Kept of the remote scp's standard error, to explain a failure.
    private const int ScpErrorBytes = 1024;

    /// <summary>Copies a local file, or with <see cref="ScpOptions.Recursive"/> a directory tree, to the server with the classic
    /// scp protocol; the server needs an <c>scp</c> program.</summary>
    /// <param name="localPath">The file or directory. Symbolic links are followed.</param>
    /// <param name="remotePath">Where it goes: inside this path when it is a directory, else at it. It is quoted for a POSIX shell
    /// and taken literally (no <c>~</c> or wildcard expansion); a relative path starts at the remote home.</param>
    /// <param name="options">Recursion, preservation, progress and limits.</param>
    /// <param name="cancellationToken">Stops the transfer.</param>
    /// <remarks>A transfer that throws or is cancelled leaves on the server whatever had arrived: the file being written may be
    /// cut short, and one that existed may hold new data followed by old at its old length. Files already copied stay.</remarks>
    /// <exception cref="SshScpException">The server reported an error or broke off, a limit was passed, or a file changed
    /// while being read.</exception>
    /// <exception cref="ArgumentException">The path is a directory and recursion is off.</exception>
    /// <exception cref="IOException">Reading a local file failed.</exception>
    [UnsupportedOSPlatform("browser")]
    public async Task UploadAsync(string localPath, string remotePath, ScpOptions? options = null, CancellationToken cancellationToken = default)
    {
        BrowserGuard.ThrowIfBrowser("Copying local files does not work in a browser; use the overload that takes a stream.");
        ArgumentException.ThrowIfNullOrEmpty(localPath);
        options = Checked(options);
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(localPath));
        string name = Path.GetFileName(full);
        bool directory = Directory.Exists(full);
        if (!directory && !File.Exists(full))
        {
            throw new FileNotFoundException($"There is no file or directory at {localPath}.", localPath);
        }

        if (directory && !options.Recursive)
        {
            throw new ArgumentException($"{localPath} is a directory; set ScpOptions.Recursive to copy it.", nameof(localPath));
        }

        await ScpAsync('t', remotePath, options,
            (reader, writer) => new ScpSource(reader, writer, options).SendPathAsync(full, name, cancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies <paramref name="length"/> bytes of a stream to a file on the server with the classic scp protocol.</summary>
    /// <param name="source">Read from its current position; it is not disposed.</param>
    /// <param name="length">The number of bytes to send, which the protocol states first. A stream that ends sooner fails the
    /// transfer; what follows is not read.</param>
    /// <param name="remotePath">The file; when it names a directory, a file of the same name is written inside it. Quoted as in
    /// <see cref="UploadAsync(string, string, ScpOptions?, CancellationToken)"/>, which also says what a failure leaves.</param>
    /// <param name="options">The file's mode, progress and limits.</param>
    /// <param name="cancellationToken">Stops the transfer.</param>
    public async Task UploadAsync(Stream source, long length, string remotePath, ScpOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        options = Checked(options);
        string name = LastName(remotePath, trailingSlash: false);
        await ScpAsync('t', remotePath, options with { Recursive = false, Preserve = false },
            (reader, writer) => new ScpSource(reader, writer, options).SendStreamAsync(source, length, name, cancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies a remote file, or with <see cref="ScpOptions.Recursive"/> a directory tree, here with the classic scp
    /// protocol.</summary>
    /// <param name="remotePath">What to copy, quoted for a POSIX shell and taken literally (no <c>~</c> or wildcard expansion). Its
    /// last name must be a real name, not <c>.</c> or <c>..</c>, because the server has to send back exactly that.</param>
    /// <param name="localPath">Where it goes: inside this path when it is a directory, else at it.</param>
    /// <param name="options">Recursion, preservation, progress and limits.</param>
    /// <param name="cancellationToken">Stops the transfer.</param>
    /// <remarks>The server is not trusted: see <c>docs/scp.md</c>. A transfer that throws or is cancelled leaves no new file or
    /// directory at <paramref name="localPath"/>, and no partial file anywhere; when copying into a directory tree that already
    /// existed, the files finished before the failure stay.</remarks>
    /// <exception cref="SshScpException">The server reported an error, broke off, or sent something that is refused.</exception>
    /// <exception cref="IOException">Writing a local file failed, or a symbolic link is in the way.</exception>
    [UnsupportedOSPlatform("browser")]
    public async Task DownloadAsync(string remotePath, string localPath, ScpOptions? options = null, CancellationToken cancellationToken = default)
    {
        BrowserGuard.ThrowIfBrowser("Copying local files does not work in a browser; use the overload that takes a stream.");
        ArgumentException.ThrowIfNullOrEmpty(localPath);
        options = Checked(options);
        string name = LastName(remotePath, trailingSlash: true);
        using var target = new ScpFileTarget(localPath, options.Preserve);
        await ScpAsync('f', remotePath, options,
            (reader, writer) => ScpSink.ReceiveAsync(reader, writer, name, target, options, cancellationToken),
            cancellationToken).ConfigureAwait(false);
        target.Commit();
    }

    /// <summary>Copies a remote file into a stream with the classic scp protocol.</summary>
    /// <param name="remotePath">The file, as in <see cref="DownloadAsync(string, string, ScpOptions?, CancellationToken)"/>.</param>
    /// <param name="destination">Written as the data arrives, and not disposed. When this throws, what it holds is not the
    /// file.</param>
    /// <param name="options">Progress and the size limit.</param>
    /// <param name="cancellationToken">Stops the transfer.</param>
    public async Task DownloadAsync(string remotePath, Stream destination, ScpOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        options = Checked(options) with { Recursive = false, Preserve = false };
        string name = LastName(remotePath, trailingSlash: true);
        var target = new ScpStreamTarget(destination);
        await ScpAsync('f', remotePath, options,
            (reader, writer) => ScpSink.ReceiveAsync(reader, writer, name, target, options, cancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    private static ScpOptions Checked(ScpOptions? options)
    {
        options ??= new ScpOptions();
        ArgumentOutOfRangeException.ThrowIfNegative(options.MaxBytes, nameof(options));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxEntries, nameof(options));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxDepth, nameof(options));
        return options;
    }

    private static string LastName(string remotePath, bool trailingSlash)
    {
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        string path = trailingSlash ? remotePath.TrimEnd('/') : remotePath;
        string name = path[(path.LastIndexOf('/') + 1)..];
        return name is "" or "." or ".."
            ? throw new ArgumentException($"The remote path '{remotePath}' must end in the name of a file or directory.", nameof(remotePath))
            : name;
    }

    /// <summary>The command line for the remote scp. Single quotes keep every character from a POSIX shell.</summary>
    internal static byte[] ScpCommand(char direction, bool recursive, bool preserve, string remotePath, bool directory = false)
    {
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        if (remotePath.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("A remote path cannot contain NUL.", nameof(remotePath));
        }

        string quoted = "'" + remotePath.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
        return ScpText.Strict.GetBytes($"scp {(recursive ? "-r " : "")}{(preserve ? "-p " : "")}{(directory ? "-d " : "")}-{direction} -- {quoted}");
    }

    private async Task ScpAsync(char direction, string remotePath, ScpOptions options, Func<ScpReader, ScpWriter, Task> transfer,
        CancellationToken cancellationToken)
    {
        var command = new SshCommand(ScpCommand(direction, options.Recursive, options.Preserve, remotePath,
            direction == 't' && options.TargetIsDirectory))
        {
            StandardErrorBufferLimit = ScpErrorBytes,
            CopiesFiles = true,
        };
        // Copying needs no agent, and scp(1) forwards none.
        await using SshSession session = await ExecuteAsync(command, agentSocket: null, cancellationToken).ConfigureAwait(false);
        SshExit exit;
        try
        {
            var reader = new ScpReader(session.StandardOutput);
            var writer = new ScpWriter(session.StandardInput);
            await TransferAsync(reader, writer, () => transfer(reader, writer), cancellationToken).ConfigureAwait(false);
            await session.StandardInput.DisposeAsync().ConfigureAwait(false);
            exit = await session.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (SshScpException e)
        {
            string explanation = await ExplainAsync(session, cancellationToken).ConfigureAwait(false);
            if (explanation.Length == 0)
            {
                throw;
            }

            throw new SshScpException(e.Message + explanation, e);
        }

        // No status is accepted: the protocol itself has already said that everything arrived.
        if (exit.Status is not (null or 0) || exit.Signal is not null)
        {
            throw new SshScpException($"The remote scp failed.{await ExplainAsync(session, cancellationToken).ConfigureAwait(false)}");
        }
    }

    /// <summary>Runs <paramref name="transfer"/>. A server may send an error and close before the client's next write, which
    /// then fails with the error still unread: what the server said is reported in place of the failed write.</summary>
    internal static async Task TransferAsync(ScpReader reader, ScpWriter writer, Func<Task> transfer, CancellationToken cancellationToken)
    {
        try
        {
            await transfer().ConfigureAwait(false);
        }
        catch (SshScpException e) when (writer.PeerClosed)
        {
            // The channel is closed, so this reads what has already arrived; the limit is for a stream that does not end.
            using var soon = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            soon.CancelAfter(TimeSpan.FromSeconds(2));
            if (await reader.ReadPendingErrorAsync(soon.Token).ConfigureAwait(false) is { } said)
            {
                throw new SshScpException($"The server reported: {said.Message}", e);
            }

            cancellationToken.ThrowIfCancellationRequested();
            throw;
        }
    }

    /// <summary>How the remote command ended and what it wrote to standard error, if it ends soon; else nothing.</summary>
    private async Task<string> ExplainAsync(SshSession session, CancellationToken cancellationToken)
    {
        using var soon = new CancellationTokenSource(TimeSpan.FromSeconds(2), _settings.TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, soon.Token);
        var said = new byte[ScpErrorBytes];
        int length = 0;
        SshExit exit = default;
        try
        {
            await session.StandardInput.DisposeAsync().ConfigureAwait(false);
            int read;
            while (length < said.Length && (read = await session.StandardError.ReadAsync(said.AsMemory(length), linked.Token).ConfigureAwait(false)) > 0)
            {
                length += read;
            }

            exit = await session.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or SshException or IOException)
        {
            // The failure already in hand is the one to report.
        }

        var explanation = new StringBuilder();
        if (exit.Status is { } status and not 0)
        {
            explanation.Append($" The remote command exited with status {status}.");
        }

        if (length > 0)
        {
            explanation.Append($" It wrote: {ScpText.Printable(said.AsSpan(0, length)).TrimEnd('?')}");
        }

        return explanation.ToString();
    }
}
