namespace RecursiveAI.OneSsh.Runtime;

/// <summary>A channel direction, or both, as a <see cref="Stream"/>. Asynchronous only: the connection is, and blocking a thread on
/// it would risk deadlock. Disposing a writable stream sends end of file; disposing a read-only one discards what it would have
/// returned.</summary>
internal sealed class ChannelStream(DriverChannel channel, InboundQueue inbound, bool canRead, bool canWrite, uint? extendedDataType) : Stream
{
    private const string AsyncOnly = "This stream is asynchronous only; use ReadAsync, WriteAsync or CopyToAsync.";

    private bool _disposed;

    public override bool CanRead => canRead && !_disposed;

    public override bool CanWrite => canWrite && !_disposed;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!canRead)
        {
            throw new NotSupportedException("The stream is write-only.");
        }

        ObjectDisposedException.ThrowIf(_disposed && !canWrite, this);
        return inbound.ReadAsync(buffer, cancellationToken);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!canWrite)
        {
            throw new NotSupportedException("The stream is read-only.");
        }

        ObjectDisposedException.ThrowIf(_disposed, this);
        return channel.WriteAsync(buffer, extendedDataType, cancellationToken);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException(AsyncOnly);

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException(AsyncOnly);

    // Accepted bytes are already queued for sending; an empty write reports a lost connection.
    public override Task FlushAsync(CancellationToken cancellationToken) =>
        canWrite && !_disposed && channel.Completion.IsFaulted ? channel.Completion : Task.CompletedTask;

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            if (canWrite)
            {
                channel.SendEof();
            }
            else
            {
                lock (channel.Gate)
                {
                    inbound.Discard();
                }
            }
        }

        base.Dispose(disposing);
    }
}
