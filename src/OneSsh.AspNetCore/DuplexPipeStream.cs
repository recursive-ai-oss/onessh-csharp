using System.Buffers;
using System.IO.Pipelines;

namespace RecursiveAI.OneSsh.AspNetCore;

// A connection's pipes as the duplex stream the server reads and writes. One reader and one writer at a time.
internal sealed class DuplexPipeStream(IDuplexPipe pipe) : Stream
{
    private volatile bool _writing;
    private volatile bool _reading;

    public bool WriteAbandoned { get; private set; }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _reading = true;
        try
        {
            while (true)
            {
                ReadResult result = await pipe.Input.ReadAsync(cancellationToken).ConfigureAwait(false);
                ReadOnlySequence<byte> data = result.Buffer;
                int count = (int)Math.Min(data.Length, buffer.Length);
                data.Slice(0, count).CopyTo(buffer.Span);
                pipe.Input.AdvanceTo(data.GetPosition(count));
                if (count > 0 || result.IsCompleted || result.IsCanceled || buffer.IsEmpty)
                {
                    return count;
                }
            }
        }
        finally
        {
            _reading = false;
        }
    }

    // Completes once the connection has taken the bytes, which holds the sender back while the client is slow to read.
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _writing = true;
        try
        {
            FlushResult result = await pipe.Output.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (result.IsCompleted || result.IsCanceled)
            {
                throw new IOException("The connection has closed.");
            }
        }
        catch (OperationCanceledException)
        {
            WriteAbandoned = true;
            throw;
        }
        finally
        {
            _writing = false;
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("Read asynchronously.");

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("Write asynchronously.");

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    // Completing a pipe under a pending call is not allowed; Kestrel completes both once the handler returns.
    public override async ValueTask DisposeAsync()
    {
        if (_writing)
        {
            WriteAbandoned = true;
            pipe.Output.CancelPendingFlush();
        }
        else
        {
            await pipe.Output.CompleteAsync().ConfigureAwait(false);
        }

        if (_reading)
        {
            pipe.Input.CancelPendingRead();
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }
}
