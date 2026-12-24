using System.Globalization;
using System.Linq;
using System.Threading;

namespace RecursiveAI.OneSsh;

/// <summary>What a file says, for one that anyone can make a server look at before authenticating. One parsed copy and its
/// content are kept and handed to every caller while the file stays the same, and one caller at a time holds the file to parse
/// it anew. So what many callers hold at once does not grow with the file.
/// <para>Every look opens the file, so one that is missing, may not be read or is over the limit is refused at once. Whether it
/// still says the same is told by comparing it, piece by piece, with the content last parsed. With <paramref name="reuse"/>
/// zero that happens at every look, since no time or length tells that a file is the one seen before. A longer
/// <paramref name="reuse"/> lets a comparison stand for that long while the file keeps its identity, length and times, so that
/// what a flood of looks costs does not grow with the size of the file.</para></summary>
internal sealed class SharedFile<T>(
    string path, int maxBytes, SharedFile<T>.Parser parse, TimeSpan reuse = default, TimeProvider? time = null)
    where T : class
{
    private const int ChunkBytes = 16 * 1024;

    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly Lock _gate = new();
    private Kept? _kept;
    private Comparison? _compared;
    private int _comparisons;

    public delegate T Parser(ReadOnlySpan<byte> content);

    /// <summary>How often a content has been parsed.</summary>
    public int Parses { get; private set; }

    /// <summary>How often the file has been read through, to compare it or to parse it.</summary>
    internal int Comparisons => Volatile.Read(ref _comparisons);

    /// <summary>The parsed form of the file as it is now, or as it was less than the reuse time ago.</summary>
    /// <exception cref="IOException">The file cannot be read or is over the limit.</exception>
    public T Load()
    {
        long arrived = _time.GetTimestamp();
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 1);
        if (stream.CanSeek && stream.Length > maxBytes)
        {
            throw TooLarge(maxBytes);
        }

        // Null for what is compared at every look: everything without a reuse time, and a pipe.
        Stamp? stamp = reuse > TimeSpan.Zero && stream.CanSeek ? StampOf(stream) : null;
        if (stamp is { } now)
        {
            if (Standing(now, arrived) is { } standing)
            {
                return standing;
            }
        }
        else if (Seen(stream) is { } known)
        {
            return known;
        }

        lock (_gate)
        {
            // Whoever held the lock before may have done the work.
            if (stamp is { } still && Standing(still, arrived) is { } standing)
            {
                return standing;
            }

            long started = _time.GetTimestamp();
            try
            {
                T value = Seen(stream) ?? Parse(stream);
                Volatile.Write(ref _compared, stamp is { } taken ? new(taken, started, value) : null);
                return value;
            }
            catch
            {
                Volatile.Write(ref _compared, null);
                throw;
            }
        }
    }

    // The last comparison, when it still speaks for the file: the same file to all appearances, and compared recently enough or
    // by a read that began after this look did. The stamp is taken before the content is read, so a file that changes while it
    // is read does not keep the stamp it was given.
    private T? Standing(Stamp stamp, long arrived) =>
        Volatile.Read(ref _compared) is { } last && last.Stamp == stamp
            && (last.Started >= arrived || _time.GetElapsedTime(last.Started) < reuse)
            ? last.Value
            : null;

    private T Parse(FileStream stream)
    {
        var content = new MemoryStream(stream.CanSeek ? (int)Math.Min(stream.Length, maxBytes) : 0);
        Read(stream, maxBytes, chunk => content.Write(chunk.Span));
        ReadOnlySpan<byte> bytes = content.GetBuffer().AsSpan(0, (int)content.Length);

        // Kept beside the very bytes parsed, whatever the file holds by now.
        if (_kept is not { } last || !bytes.SequenceEqual(last.Content))
        {
            Parses++;
            last = new(bytes.ToArray(), parse(bytes));
            Volatile.Write(ref _kept, last);
        }

        return last.Value;
    }

    // What was parsed, when the file still holds those bytes. It leaves a file that can be rewound at its start.
    private T? Seen(FileStream stream)
    {
        if (reuse > TimeSpan.Zero)
        {
            Interlocked.Increment(ref _comparisons);
        }

        if (!stream.CanSeek || Volatile.Read(ref _kept) is not { } seen)
        {
            return null;
        }

        // The contents are public, so the comparison need not take constant time.
        stream.Position = 0;
        int at = 0;
        bool same = true;
        Read(stream, maxBytes, chunk =>
        {
            same = same && chunk.Length <= seen.Content.Length - at && chunk.Span.SequenceEqual(seen.Content.AsSpan(at, chunk.Length));
            at += chunk.Length;
        });
        stream.Position = 0;
        return same && at == seen.Content.Length ? seen.Value : null;
    }

    private static Stamp StampOf(FileStream stream) => new(
        Identity(stream), stream.Length,
        File.GetLastWriteTimeUtc(stream.SafeFileHandle), File.GetCreationTimeUtc(stream.SafeFileHandle));

    // Which file this is, so that one renamed over another counts at once even with the same length and times. Linux tells it in
    // proc_pid_fdinfo(5). .NET tells it nowhere else, where such a file counts when the reuse time is over.
    private static string? Identity(FileStream stream)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            string info = File.ReadAllText(
                "/proc/self/fdinfo/" + stream.SafeFileHandle.DangerousGetHandle().ToString(CultureInfo.InvariantCulture));
            return string.Join('|', info.Split('\n').Where(static line => line.StartsWith("mnt_id:", StringComparison.Ordinal)
                || line.StartsWith("ino:", StringComparison.Ordinal)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static IOException TooLarge(int maxBytes) => new($"it is over {maxBytes / (1024 * 1024)} MiB");

    // The limit is on what is read, one byte past it at the most: a file may grow meanwhile, and a device has no length.
    internal static void Read(Stream stream, int maxBytes, Action<ReadOnlyMemory<byte>> take)
    {
        var buffer = new byte[ChunkBytes];
        long total = 0;
        int count;
        while ((count = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, maxBytes + 1L - total))) > 0)
        {
            if ((total += count) > maxBytes)
            {
                throw TooLarge(maxBytes);
            }

            take(buffer.AsMemory(0, count));
        }
    }

    private sealed record Kept(byte[] Content, T Value);

    private readonly record struct Stamp(string? Identity, long Length, DateTime Written, DateTime Created);

    private sealed record Comparison(Stamp Stamp, long Started, T Value);
}
