using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneSsh.Scp;
using RecursiveAI.OneSsh.Terminal.Unix;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneSsh.Server;

/// <summary>One side of one <c>scp</c> transfer under a principal's root. Every file system access is one name relative to an
/// open directory.</summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed class ScpServer
{
    private const int BufferSize = 32 * 1024;
    private const UnixFileMode Permissions = (UnixFileMode)0x1FF;
    private const UnixFileMode OwnerAll = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private readonly ScpCommand _command;
    private readonly SshScpGrant _grant;
    private readonly ScpReader _reader;
    private readonly ScpWriter _writer;
    private readonly byte[] _buffer = new byte[BufferSize];
    private long _bytes;
    private int _entries;
    private bool _warned;

    private ScpServer(ScpCommand command, SshScpGrant grant, Stream input, Stream output)
    {
        _command = command;
        _grant = grant;
        _reader = new ScpReader(input);
        _writer = new ScpWriter(output);
    }

    public static SshSessionHandler Handler(ScpCommand command, SshScpGrant grant) => async (session, cancellationToken) =>
    {
        var server = new ScpServer(command, grant, session.StandardInput, session.StandardOutput);
        try
        {
            string[] path = Segments(command.Path);
            using var root = ConfinedDirectory.OpenRoot(grant.Root);
            if (command.Upload)
            {
                await server.ReceiveAsync(root, path, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await server.SendAsync(root, path, cancellationToken).ConfigureAwait(false);
            }

            return server._warned ? 1 : 0;
        }
        catch (Refused e)
        {
            await server.ReportAsync(e.Message, fatal: true, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // The system's own words name paths of the server.
            await server.ReportAsync("the server could not do that with its files", fatal: true, cancellationToken).ConfigureAwait(false);
        }
        catch (SshScpException)
        {
            await server.ReportAsync("the transfer did not follow the protocol", fatal: true, cancellationToken).ConfigureAwait(false);
        }

        return 1;
    };

    // Names below the root: a leading "/" or "~" is the root itself.
    private static string[] Segments(string path)
    {
        if (path == "~" || path.StartsWith("~/", StringComparison.Ordinal))
        {
            path = path[1..];
        }

        string[] segments = [.. path.Split('/').Where(s => s is not ("" or "."))];
        return segments.Any(s => s == ".." || s.Any(char.IsControl)) ? throw new Refused("that path is not served") : segments;
    }

    private static ConfinedDirectory Walk(ConfinedDirectory root, IEnumerable<string> segments)
    {
        ConfinedDirectory current = ConfinedDirectory.OpenRoot(root.Path);
        try
        {
            foreach (string segment in segments)
            {
                ConfinedDirectory next = current.TryOpenDirectory(segment) ?? throw new Refused("no such directory");
                current.Dispose();
                current = next;
            }

            return current;
        }
        catch
        {
            current.Dispose();
            throw;
        }
    }

    // ---- Upload (scp -t) ----

    private sealed record Level(ConfinedDirectory Directory, int Mode, ScpTimesRecord? Times, bool Created, string? Temporary, string? Final);

    private async Task ReceiveAsync(ConfinedDirectory root, string[] path, CancellationToken cancellationToken)
    {
        // Where entries go: into the target when it is a directory, else into its parent under the target's name.
        ConfinedDirectory destination;
        string? name = null;
        if (path.Length == 0)
        {
            destination = Walk(root, path);
        }
        else
        {
            ConfinedDirectory parent = Walk(root, path[..^1]);
            ConfinedDirectory? target = null;
            try
            {
                target = parent.TryOpenDirectory(path[^1]);
            }
            finally
            {
                if (target is not null)
                {
                    parent.Dispose();
                }
            }

            destination = target ?? parent;
            name = target is null ? path[^1] : null;
        }

        var levels = new Stack<Level>();
        using (destination)
        {
            if (name is not null && (_command.TargetIsDirectory || _command.Path.EndsWith('/')))
            {
                throw new Refused("the target is not a directory");
            }

            try
            {
                await ReceiveRecordsAsync(destination, name, levels, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // What was not completed: a new tree goes, an existing directory keeps the files that arrived whole. The outermost
                // unfinished new directory holds everything else that is new.
                Level[] open = [.. levels.Reverse()];
                int unfinished = Array.FindIndex(open, l => l.Temporary is not null);
                if (unfinished >= 0)
                {
                    RemoveTree(unfinished > 0 ? open[unfinished - 1].Directory : destination, open[unfinished].Temporary!, 0);
                }

                foreach (Level level in open)
                {
                    level.Directory.Dispose();
                }
            }
        }
    }

    private async Task ReceiveRecordsAsync(ConfinedDirectory destination, string? targetName, Stack<Level> levels, CancellationToken cancellationToken)
    {
        ScpTimesRecord? times = null;
        int topEntries = 0;
        await _writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
        while (await _reader.ReadRecordAsync(cancellationToken).ConfigureAwait(false) is { } record)
        {
            ConfinedDirectory into = levels.Count > 0 ? levels.Peek().Directory : destination;
            switch (record)
            {
                case ScpTimesRecord next when times is null:
                    times = next;
                    break;

                case ScpEndRecord when levels.Count > 0 && times is null:
                    Level done = levels.Peek();
                    Complete(done, levels.Count > 1 ? levels.ElementAt(1).Directory : destination);
                    levels.Pop();
                    done.Directory.Dispose();
                    break;

                case ScpDirectoryRecord directory when _command.Recursive:
                    if (levels.Count >= _grant.MaxDepth)
                    {
                        throw new Refused("the tree is too deep");
                    }

                    levels.Push(Enter(into, EntryName(directory.Name, 0), directory.Mode, times));
                    times = null;
                    break;

                case ScpFileRecord file:
                    await ReceiveFileAsync(into, EntryName(file.Name, file.Size), file, times, cancellationToken).ConfigureAwait(false);
                    times = null;
                    break;

                case ScpErrorRecord { Fatal: false }:
                    _warned = true;
                    continue;

                default:
                    throw new Refused("the transfer did not follow the protocol");
            }

            await _writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
        }

        if (levels.Count > 0)
        {
            throw new Refused("the transfer ended before it was complete");
        }

        string EntryName(string sent, long size)
        {
            if (ScpText.NameRefusal(sent, windows: false) is { } why)
            {
                throw new Refused("a name is refused because " + why);
            }

            Count(size);
            if (levels.Count > 0 || targetName is null)
            {
                return sent;
            }

            // A target that is not a directory names the one thing sent.
            return ++topEntries == 1 ? targetName : throw new Refused("the target is not a directory");
        }
    }

    private static Level Enter(ConfinedDirectory parent, string name, int mode, ScpTimesRecord? times)
    {
        if (parent.TryOpenDirectory(name) is { } existing)
        {
            return new(existing, mode, times, Created: false, Temporary: null, Final: null);
        }

        using (SafeFileHandle? file = parent.TryOpenFile(name))
        {
            if (file is not null)
            {
                throw new Refused($"{name} is not a directory");
            }
        }

        // Writable while it is filled, whatever its mode is to be. A new tree gets its name when it is whole.
        string temporary = TemporaryName();
        return new(parent.CreateDirectory(temporary, (UnixFileMode)mode | OwnerAll), mode, times, Created: true, temporary, name);
    }

    private void Complete(Level level, ConfinedDirectory parent)
    {
        SafeFileHandle handle = level.Directory.Handle;
        if (_command.Preserve)
        {
            File.SetUnixFileMode(handle, (UnixFileMode)level.Mode & Permissions);
            if (level.Times is { } times)
            {
                SetTimes(handle, times);
            }
        }
        else if (level.Created && ((UnixFileMode)level.Mode & OwnerAll) != OwnerAll)
        {
            File.SetUnixFileMode(handle, File.GetUnixFileMode(handle) & ~(OwnerAll & ~(UnixFileMode)level.Mode));
        }

        if (level.Temporary is { } temporary)
        {
            parent.Rename(temporary, level.Final!);
        }
    }

    private async Task ReceiveFileAsync(
        ConfinedDirectory into, string name, ScpFileRecord file, ScpTimesRecord? times, CancellationToken cancellationToken)
    {
        // A file that exists keeps its mode unless the mode was asked for; its set-user-ID bit must not land on new content.
        UnixFileMode? kept = null;
        using (SafeFileHandle? existing = into.TryOpenFile(name))
        {
            if (existing is not null)
            {
                if ((File.GetAttributes(existing) & FileAttributes.Directory) != 0)
                {
                    throw new Refused($"{name} is a directory");
                }

                kept = File.GetUnixFileMode(existing) & Permissions;
            }
        }

        UnixFileMode mode = (UnixFileMode)file.Mode & Permissions;
        string temporary = TemporaryName();
        SafeFileHandle handle = into.CreateFile(temporary, mode);
        bool renamed = false;
        try
        {
            await _writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
            for (long received = 0; received < file.Size;)
            {
                int count = (int)Math.Min(_buffer.Length, file.Size - received);
                count = await _reader.ReadContentAsync(_buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                await RandomAccess.WriteAsync(handle, _buffer.AsMemory(0, count), received, cancellationToken).ConfigureAwait(false);
                received += count;
            }

            if (await _reader.ReadStatusAsync(cancellationToken).ConfigureAwait(false) is not null)
            {
                throw new Refused($"the sender gave up on {name}");
            }

            if (_command.Preserve || kept is not null)
            {
                File.SetUnixFileMode(handle, _command.Preserve ? mode : kept!.Value);
            }

            if (_command.Preserve && times is not null)
            {
                SetTimes(handle, times);
            }

            into.Rename(temporary, name);
            renamed = true;
        }
        finally
        {
            handle.Dispose();
            if (!renamed)
            {
                into.TryRemoveFile(temporary);
            }
        }
    }

    private static void SetTimes(SafeFileHandle handle, ScpTimesRecord times)
    {
        File.SetLastWriteTimeUtc(handle, DateTime.UnixEpoch.AddSeconds(times.Modified));
        File.SetLastAccessTimeUtc(handle, DateTime.UnixEpoch.AddSeconds(times.Accessed));
    }

    private static string TemporaryName() => ".onessh-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)) + ".part";

    // Best effort: what is left stays under its temporary name.
    private static void RemoveTree(ConfinedDirectory parent, string name, int depth)
    {
        try
        {
            using ConfinedDirectory? directory = parent.TryOpenDirectory(name);
            if (directory is null || depth > 256)
            {
                return;
            }

            File.SetUnixFileMode(directory.Handle, File.GetUnixFileMode(directory.Handle) | OwnerAll);
            foreach (string child in Names(directory))
            {
                if (!directory.TryRemoveFile(child))
                {
                    RemoveTree(directory, child, depth + 1);
                }
            }

            parent.TryRemoveDirectory(name);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }

    // Listed by path, which may by now lead elsewhere: whoever uses a name opens it in the directory itself.
    private static IEnumerable<string> Names(ConfinedDirectory directory) =>
        Directory.EnumerateFileSystemEntries(directory.Path, "*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false })
            .Select(p => System.IO.Path.GetFileName(p)!);

    // ---- Download (scp -f) ----

    private async Task SendAsync(ConfinedDirectory root, string[] path, CancellationToken cancellationToken)
    {
        using ConfinedDirectory parent = Walk(root, path.Length > 0 ? path[..^1] : path);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        if (!await SendEntryAsync(parent, path.Length > 0 ? path[^1] : ".", 0, cancellationToken).ConfigureAwait(false))
        {
            throw new Refused("no such file or directory");
        }
    }

    // False when there is nothing of that name.
    private async Task<bool> SendEntryAsync(ConfinedDirectory parent, string name, int depth, CancellationToken cancellationToken)
    {
        ConfinedDirectory? directory = null;
        SafeFileHandle? file = null;
        try
        {
            try
            {
                directory = name == "." ? Walk(parent, []) : parent.TryOpenDirectory(name);
                file = directory is null ? parent.TryOpenFile(name) : null;
            }
            catch (IOException)
            {
                await SkipAsync($"{name} is not a file or directory that is served", cancellationToken).ConfigureAwait(false);
                return true;
            }

            if (directory is null && file is null)
            {
                return false;
            }

            if (ScpWriter.Unsendable(name == "." ? "x" : name) is not null)
            {
                await SkipAsync("a name cannot be sent", cancellationToken).ConfigureAwait(false);
                return true;
            }

            if (directory is not null)
            {
                await SendDirectoryAsync(directory, name, depth, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await SendFileAsync(file!, name, cancellationToken).ConfigureAwait(false);
            }

            return true;
        }
        finally
        {
            directory?.Dispose();
            file?.Dispose();
        }
    }

    private async Task SendDirectoryAsync(ConfinedDirectory directory, string name, int depth, CancellationToken cancellationToken)
    {
        if (!_command.Recursive)
        {
            await SkipAsync($"{name} is a directory", cancellationToken).ConfigureAwait(false);
            return;
        }

        if (depth >= _grant.MaxDepth)
        {
            throw new Refused("the tree is too deep");
        }

        Count(0);
        var children = new List<string>();
        foreach (string child in Names(directory))
        {
            if (children.Count >= _grant.MaxEntries)
            {
                throw new Refused("there are too many files");
            }

            children.Add(child);
        }

        children.Sort(StringComparer.Ordinal);
        await SendTimesAsync(directory.Handle, cancellationToken).ConfigureAwait(false);
        int mode = (int)File.GetUnixFileMode(directory.Handle);
        if (name == ".")
        {
            await _writer.WriteOwnDirectoryAsync(mode, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await _writer.WriteDirectoryAsync(mode, name, cancellationToken).ConfigureAwait(false);
        }
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        foreach (string child in children)
        {
            if (!await SendEntryAsync(directory, child, depth + 1, cancellationToken).ConfigureAwait(false))
            {
                // The listed name itself is not repeated: the listing may have been of another directory.
                await SkipAsync("an entry disappeared or has a name that cannot be sent", cancellationToken).ConfigureAwait(false);
            }
        }

        await _writer.WriteEndAsync(cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task SendFileAsync(SafeFileHandle file, string name, CancellationToken cancellationToken)
    {
        long length;
        try
        {
            length = RandomAccess.GetLength(file);
        }
        catch (NotSupportedException)
        {
            // A pipe or a socket.
            await SkipAsync($"{name} is not a regular file", cancellationToken).ConfigureAwait(false);
            return;
        }

        Count(length);
        await SendTimesAsync(file, cancellationToken).ConfigureAwait(false);
        await _writer.WriteFileAsync((int)File.GetUnixFileMode(file), length, name, cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
        for (long sent = 0; sent < length;)
        {
            int count = (int)Math.Min(_buffer.Length, length - sent);
            int read = await RandomAccess.ReadAsync(file, _buffer.AsMemory(0, count), sent, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                // The announced length cannot be taken back; ending here tells the client the file is not whole.
                throw new Refused($"{name} became shorter while it was read");
            }

            await _writer.WriteContentAsync(_buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            sent += read;
        }

        await _writer.WriteSuccessAsync(cancellationToken).ConfigureAwait(false);
        await ExpectAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task SendTimesAsync(SafeFileHandle handle, CancellationToken cancellationToken)
    {
        if (_command.Preserve)
        {
            await _writer.WriteTimesAsync(
                Seconds(File.GetLastWriteTimeUtc(handle)), Seconds(File.GetLastAccessTimeUtc(handle)), cancellationToken).ConfigureAwait(false);
            await ExpectAsync(cancellationToken).ConfigureAwait(false);
        }

        static long Seconds(DateTime time) => new DateTimeOffset(time, TimeSpan.Zero).ToUnixTimeSeconds();
    }

    private async Task ExpectAsync(CancellationToken cancellationToken)
    {
        if (await _reader.ReadStatusAsync(cancellationToken).ConfigureAwait(false) is { } error)
        {
            if (error.Fatal)
            {
                throw new Refused("the receiver gave up");
            }

            _warned = true;
        }
    }

    private void Count(long length)
    {
        if (++_entries > _grant.MaxEntries)
        {
            throw new Refused("there are too many files");
        }

        if (length > _grant.MaxBytes - _bytes)
        {
            throw new Refused("the transfer is too large");
        }

        _bytes += length;
    }

    // An entry left out of a download: the rest follows, and the exit status says that not everything did.
    private ValueTask SkipAsync(string message, CancellationToken cancellationToken)
    {
        _warned = true;
        return ReportAsync(message, fatal: false, cancellationToken);
    }

    private async ValueTask ReportAsync(string message, bool fatal, CancellationToken cancellationToken)
    {
        try
        {
            await _writer.WriteErrorAsync("scp: " + message, fatal, cancellationToken).ConfigureAwait(false);
        }
        catch (SshScpException)
        {
            // The client is gone.
        }
    }

    private sealed class Refused(string message) : Exception(message);
}
