using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

/// <summary>One direction of a session channel as a handler holds it. Standard input and output share a channel, so disposing the
/// input, or standard error, must not end the output.</summary>
internal sealed class SessionStream(Stream inner, bool input, bool endsOnDispose) : Stream
{
    private const string AsyncOnly = "Session streams are asynchronous only; use ReadAsync, WriteAsync or CopyToAsync.";

    public override bool CanRead => input && inner.CanRead;

    public override bool CanWrite => !input && inner.CanWrite;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        input ? inner.ReadAsync(buffer, cancellationToken) : throw new NotSupportedException("The stream is write-only.");

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        input ? throw new NotSupportedException("The stream is read-only.") : inner.WriteAsync(buffer, cancellationToken);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException(AsyncOnly);

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException(AsyncOnly);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && endsOnDispose)
        {
            inner.Dispose();
        }

        base.Dispose(disposing);
    }
}
