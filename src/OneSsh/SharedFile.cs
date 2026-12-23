using System.Security.Cryptography;
using System.Threading;

namespace RecursiveAI.OneSsh;

/// <summary>What a file says, for one that anyone can make a server read before authenticating. It is read for every look, since
/// no time or length tells that a file is the one seen before, but only through a hash: one parsed copy is kept and handed to
/// every caller while the content stays the same, and one caller at a time holds the content to parse it anew. So what many
/// callers hold at once does not grow with the file.</summary>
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

            // Kept under the digest of the very bytes parsed, whatever the file holds by now.
            byte[] digest = SHA256.HashData(bytes);
            if (_kept is not { } last || !last.Digest.AsSpan().SequenceEqual(digest))
            {
                Parses++;
                last = new(digest, parse(bytes));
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

        stream.Position = 0;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Read(stream, maxBytes, chunk => hash.AppendData(chunk.Span));
        stream.Position = 0;
        return seen.Digest.AsSpan().SequenceEqual(hash.GetHashAndReset()) ? seen.Value : null;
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

    private sealed record Kept(byte[] Digest, T Value);
}
