using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The side of an upload that has the files.</summary>
internal sealed class ScpSource(ScpReader reader, ScpWriter writer, ScpOptions options)
{
    private const int BufferSize = 32 * 1024;

    private readonly byte[] _buffer = new byte[BufferSize];
    private long _bytes;
    private int _entries;

    /// <summary>Sends the file or tree at <paramref name="path"/> under <paramref name="name"/>.</summary>
    public async Task SendPathAsync(string path, string name, CancellationToken cancellationToken)
    {
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        await SendEntryAsync(path, name, name, depth: 0, parent: null, new HashSet<string>(StringComparer.Ordinal), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends <paramref name="length"/> bytes of <paramref name="source"/> as one file.</summary>
    public async Task SendStreamAsync(Stream source, long length, string name, CancellationToken cancellationToken)
    {
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        Count(name, length);
        await SendFileAsync(source, (int)options.StreamMode, length, name, name, cancellationToken).ConfigureAwait(false);
    }

    private async Task SendEntryAsync(string path, string name, string relative, int depth, string? parent, HashSet<string> ancestors,
        CancellationToken cancellationToken)
    {
        // Symbolic links are followed, as scp does: what is sent is what the link leads to.
        var link = new FileInfo(path);
        FileSystemInfo? target = link.LinkTarget is null ? null : link.ResolveLinkTarget(returnFinalTarget: true);
        string real = target?.FullName ?? Path.GetFullPath(path);
        bool directory = Directory.Exists(real);
        if (!directory && !File.Exists(real))
        {
            throw new FileNotFoundException($"There is no file or directory at {path}.", path);
        }

        if (directory && !options.Recursive)
        {
            throw new ArgumentException($"{path} is a directory; set ScpOptions.Recursive to copy it.");
        }

        FileSystemInfo information = directory ? new DirectoryInfo(real) : new FileInfo(real);
        long length = information is FileInfo file ? FileSize.Of(file) : 0;
        Count(relative, length);
        int mode = OperatingSystem.IsWindows() ? (directory ? 0x1ED : 0x1A4) : (int)File.GetUnixFileMode(real) & 0x1FF;
        if (options.Preserve)
        {
            await writer.WriteTimesAsync(Seconds(information.LastWriteTimeUtc), Seconds(information.LastAccessTimeUtc), cancellationToken).ConfigureAwait(false);
            await ExpectAsync(cancellationToken).ConfigureAwait(false);
        }

        if (!directory)
        {
            // Only a file with a length is opened: a named pipe or a device reports none, and opening one can block for ever.
            using Stream content = length == 0
                ? Stream.Null
                : new FileStream(real, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0, useAsync: true);
            await SendFileAsync(content, mode, length, name, relative, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (depth >= options.MaxDepth)
        {
            throw new SshScpException($"{path} is deeper than MaxDepth ({options.MaxDepth}).");
        }

        string canonical = target?.FullName ?? (parent is null ? real : Path.Combine(parent, name));
        if (!ancestors.Add(canonical))
        {
            throw new SshScpException($"{path} is a symbolic link to a directory that contains it.");
        }

        var children = new List<string>();
        var everything = new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false };
        foreach (string child in Directory.EnumerateFileSystemEntries(real, "*", everything))
        {
            if (children.Count >= options.MaxEntries)
            {
                throw new SshScpException($"{path} holds more than MaxEntries ({options.MaxEntries}).");
            }

            children.Add(child);
        }

        children.Sort(StringComparer.Ordinal);
        await writer.WriteDirectoryAsync(mode, name, cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        foreach (string child in children)
        {
            string childName = Path.GetFileName(child);
            await SendEntryAsync(child, childName, relative + "/" + childName, depth + 1, canonical, ancestors, cancellationToken).ConfigureAwait(false);
        }

        ancestors.Remove(canonical);
        await writer.WriteEndAsync(cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task SendFileAsync(Stream content, int mode, long length, string name, string relative, CancellationToken cancellationToken)
    {
        await writer.WriteFileAsync(mode, length, name, cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        long sent = 0;
        while (sent < length)
        {
            int count = (int)Math.Min(_buffer.Length, length - sent);
            int read = await content.ReadAsync(_buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new SshScpException($"{relative} ended after {sent} of {length} bytes.");
            }

            await writer.WriteContentAsync(_buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            sent += read;
            options.Progress?.Report(new ScpProgress(relative, sent, length));
        }

        if (length == 0)
        {
            options.Progress?.Report(new ScpProgress(relative, 0, 0));
        }

        await writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
    }

    private void Count(string relative, long length)
    {
        if (++_entries > options.MaxEntries)
        {
            throw new SshScpException($"The transfer holds more than MaxEntries ({options.MaxEntries}).");
        }

        if (length > options.MaxBytes - _bytes)
        {
            throw new SshScpException($"{relative} takes the transfer over MaxBytes ({options.MaxBytes}).");
        }

        _bytes += length;
    }

    // The first error ends the transfer; scp would go on with the other files.
    private async Task ExpectAsync(CancellationToken cancellationToken)
    {
        if (await reader.ReadStatusAsync(cancellationToken).ConfigureAwait(false) is { } error)
        {
            throw new SshScpException($"The server reported: {error.Message}");
        }
    }

    private static long Seconds(DateTime time) => new DateTimeOffset(time, TimeSpan.Zero).ToUnixTimeSeconds();
}
