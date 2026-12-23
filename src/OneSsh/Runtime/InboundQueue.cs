using System.Buffers;
using System.Runtime.ExceptionServices;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>
/// The unread bytes of one channel direction. Without a limit, bytes are credited to the channel window as the reader takes them, so
/// the window bounds what is held. With a limit, they are credited as they arrive, at most that many are held and the rest is
/// dropped. Members other than <see cref="ReadAsync"/> are called under the channel's lock.
/// </summary>
internal sealed class InboundQueue(DriverChannel channel, int? limit)
{
    // Arrivals are packed into shared segments, each about as large as what is already held, so that what is held costs memory in
    // proportion to its bytes whether they come one at a time or a packet at a time.
    private const int SmallestSegment = 256;
    private const int LargestSegment = 32 * 1024;

    private readonly Queue<byte[]> _segments = new();
    private byte[]? _tail;
    private int _head;
    private int _filled;
    private long _buffered;
    private TaskCompletionSource? _readable;
    private Exception? _failure;
    private bool _ended;
    private bool _discarding;

    /// <summary>True once bytes were dropped for the limit.</summary>
    public bool IsTruncated { get; private set; }

    public void Append(ReadOnlySpan<byte> data)
    {
        if (limit is not null || _discarding)
        {
            channel.Credit(data.Length);
        }

        if (_discarding || _ended)
        {
            return;
        }

        if (limit is { } most)
        {
            int room = (int)Math.Max(0, most - _buffered);
            if (data.Length > room)
            {
                IsTruncated = true;
                data = data[..room];
            }
        }

        while (!data.IsEmpty)
        {
            if (_tail is null || _filled == _tail.Length)
            {
                int size = (int)Math.Clamp(Math.Max(data.Length, _buffered), SmallestSegment, LargestSegment);
                _tail = ArrayPool<byte>.Shared.Rent(size);
                _filled = 0;
                _segments.Enqueue(_tail);
            }

            int count = Math.Min(data.Length, _tail.Length - _filled);
            data[..count].CopyTo(_tail.AsSpan(_filled));
            _filled += count;
            _buffered += count;
            data = data[count..];
        }

        Pulse();
    }

    /// <summary>The peer's end of file or close: what is buffered is still read, then the end.</summary>
    public void End()
    {
        if (_failure is null)
        {
            _ended = true;
            Pulse();
        }
    }

    /// <summary>The stream broke. A stream that already ended stays ended.</summary>
    public void Fail(Exception error)
    {
        if (!_ended)
        {
            _failure ??= error;
            Pulse();
        }
    }

    /// <summary>The reader is gone: drop what is held and what arrives.</summary>
    public void Discard()
    {
        if (_discarding)
        {
            return;
        }

        _discarding = true;
        if (limit is null)
        {
            channel.Credit((int)_buffered);
        }

        while (_segments.TryDequeue(out byte[]? segment))
        {
            ArrayPool<byte>.Shared.Return(segment);
        }

        _tail = null;
        _head = _filled = 0;
        _buffered = 0;
        Pulse();
    }

    /// <summary>Reads at least one byte, or 0 at the end. An empty buffer waits until there is something to read. A lost connection
    /// throws once the bytes that arrived before it are read.</summary>
    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Task wait;
            lock (channel.Gate)
            {
                ObjectDisposedException.ThrowIf(_discarding, typeof(Stream));
                if (_buffered > 0)
                {
                    return Take(destination.Span);
                }

                if (_ended)
                {
                    return 0;
                }

                if (_failure is { } failure)
                {
                    // A fresh throw site each time, keeping the type.
                    ExceptionDispatchInfo.Throw(failure);
                }

                wait = (_readable ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private int Take(Span<byte> destination)
    {
        int total = 0;
        while (!destination.IsEmpty && _buffered > 0)
        {
            byte[] segment = _segments.Peek();
            // A segment is filled to its end before the next is started.
            int end = ReferenceEquals(segment, _tail) ? _filled : segment.Length;
            int count = Math.Min(destination.Length, end - _head);
            segment.AsSpan(_head, count).CopyTo(destination);
            destination = destination[count..];
            _head += count;
            _buffered -= count;
            total += count;
            if (_head == end)
            {
                _segments.Dequeue();
                ArrayPool<byte>.Shared.Return(segment);
                _head = 0;
                if (ReferenceEquals(segment, _tail))
                {
                    _tail = null;
                    _filled = 0;
                }
            }
        }

        if (limit is null)
        {
            channel.Credit(total);
        }

        return total;
    }

    private void Pulse()
    {
        _readable?.TrySetResult();
        _readable = null;
    }
}
