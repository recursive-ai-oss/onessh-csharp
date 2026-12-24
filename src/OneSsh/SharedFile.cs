using System.Threading;

namespace RecursiveAI.OneSsh;

/// <summary>What a file says, for one that anyone can make a server read before authenticating. It is read for every look, since
/// no time or length tells that a file is the one seen before, and compared piece by piece with the content last parsed: one
/// parsed copy and its content are kept and handed to every caller while the file stays the same, and one caller at a time
/// holds the file to parse it anew. So what many callers hold at once does not grow with the file.</summary>
internal sealed class SharedFile<T>(string path, int maxBytes, SharedFile<T>.Parser parse)
    where T : class
{
    private const int ChunkBytes = 16 * 1024;

    private readonly Lock _gate = new();
    private Kept? _kept;

    public delegate T Parser(ReadOnlySpan<byte> content);

    /// <summary>How often a content has been parsed.</summary>
    public int Parses { get; private set; }

    /// <summary>The parsed form of the file as it is now.</summary>
    /// <exception cref="IOException">The file cannot be read or is over the limit.</exception>
    public T Load()
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 1);
        if (Seen(stream) is { } known)
        {
            return known;
        }

        lock (_gate)
        {
            // Whoever held the lock before may have parsed what is there now.
            if (Seen(stream) is { } parsed)
            {
                return parsed;
            }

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
    }

    // What was parsed, when the file still holds those bytes. It leaves a file that can be rewound at its start.
    private T? Seen(FileStream stream)
    {
        if (!stream.CanSeek || Volatile.Read(ref _kept) is not { } seen)
        {
            return null;
        }

        // Compared rather than hashed: a peer can cause a look with a few bytes (a public key query), and comparing costs a
        // fraction of a digest of the same file. The contents are public, so the comparison need not take constant time.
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
                throw new IOException($"it is over {maxBytes / (1024 * 1024)} MiB");
            }

            take(buffer.AsMemory(0, count));
        }
    }

    private sealed record Kept(byte[] Content, T Value);
}
