using System.Linq;
using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The side of a download that takes the files. The server is not trusted: it decides nothing about where they go
/// beyond the names of the entries inside what was asked for.</summary>
internal static class ScpSink
{
    private const int BufferSize = 32 * 1024;

    /// <summary>Takes one file, or one tree when <see cref="ScpOptions.Recursive"/> is set, called
    /// <paramref name="requestedName"/>.</summary>
    public static async Task ReceiveAsync(ScpReader reader, ScpWriter writer, string requestedName, IScpTarget target, ScpOptions options,
        CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[BufferSize];
        var names = new List<string>();
        ScpTimesRecord? times = null;
        bool complete = false;
        int entries = 0;
        long total = 0;

        await writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadRecordAsync(cancellationToken).ConfigureAwait(false) is { } record)
        {
            switch (record)
            {
                case ScpErrorRecord error:
                    throw new SshScpException($"The server reported: {error.Message}");

                case ScpTimesRecord next when times is null:
                    times = next;
                    break;

                case ScpEndRecord when names.Count > 0 && times is null:
                    target.EndDirectory();
                    names.RemoveAt(names.Count - 1);
                    complete = names.Count == 0;
                    break;

                case ScpDirectoryRecord directory:
                    Accept(directory.Name);
                    if (!options.Recursive)
                    {
                        throw new SshScpException($"The server sent a directory, {Shown(directory.Name)}, for a file; set ScpOptions.Recursive to copy a directory.");
                    }

                    if (names.Count >= options.MaxDepth)
                    {
                        throw new SshScpException($"The server's tree is deeper than MaxDepth ({options.MaxDepth}).");
                    }

                    target.BeginDirectory(directory.Name, directory.Mode, times);
                    names.Add(directory.Name);
                    times = null;
                    break;

                case ScpFileRecord file:
                    Accept(file.Name);
                    if (file.Size > options.MaxBytes - total)
                    {
                        throw new SshScpException($"{Shown(file.Name)} takes the transfer over MaxBytes ({options.MaxBytes}).");
                    }

                    total += file.Size;
                    Stream destination = target.BeginFile(file.Name, file.Mode, times);
                    times = null;
                    await writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
                    string path = string.Join('/', names.Append(file.Name));
                    for (long received = 0; received < file.Size;)
                    {
                        int count = (int)Math.Min(buffer.Length, file.Size - received);
                        count = await reader.ReadContentAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                        await destination.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                        received += count;
                        options.Progress?.Report(new ScpProgress(path, received, file.Size));
                    }

                    if (file.Size == 0)
                    {
                        options.Progress?.Report(new ScpProgress(path, 0, 0));
                    }

                    if (await reader.ReadStatusAsync(cancellationToken).ConfigureAwait(false) is { } failed)
                    {
                        throw new SshScpException($"The server reported: {failed.Message}");
                    }

                    await target.EndFileAsync(cancellationToken).ConfigureAwait(false);
                    complete = names.Count == 0;
                    break;

                default:
                    throw new SshScpException("The server sent records out of order.");
            }

            await writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
        }

        if (!complete)
        {
            throw new SshScpException(entries == 0 ? "The server sent nothing." : "The server ended the transfer before it was complete.");
        }

        // CVE-2019-6111 and its relatives: only what was asked for, once, and only names that stay where they are put.
        void Accept(string name)
        {
            if (complete)
            {
                throw new SshScpException($"The server sent {Shown(name)}, which was not asked for.");
            }

            if (ScpText.NameRefusal(name, OperatingSystem.IsWindows()) is { } why)
            {
                throw new SshScpException($"The server sent the name {Shown(name)}, refused because {why}.");
            }

            if (names.Count == 0 && !string.Equals(name, requestedName, StringComparison.Ordinal))
            {
                throw new SshScpException($"The server sent {Shown(name)} when {Shown(requestedName)} was asked for.");
            }

            if (++entries > options.MaxEntries)
            {
                throw new SshScpException($"The server sent more than MaxEntries ({options.MaxEntries}) files and directories.");
            }
        }
    }

    private static string Shown(string name) => $"\"{ScpText.Printable(System.Text.Encoding.UTF8.GetBytes(name))}\"";
}
