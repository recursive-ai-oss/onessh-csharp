using System.Buffers;
using System.IO.Pipelines;
using System.Net.WebSockets;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A WebSocket as a duplex stream. One loop receives into a pipe for the life of the socket, so that cancelling a read
/// does not abort the socket (cancelling <see cref="WebSocket.ReceiveAsync(Memory{byte}, CancellationToken)"/> does) and the close
/// handshake can still happen when the connection ends.</summary>
internal sealed class WebSocketTransport : Stream
{
    private const int MessageSize = 64 * 1024;

    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(1);

    private readonly WebSocket _socket;
    private readonly bool _readAhead;
    private readonly int _limit;
    private readonly Pipe _received;
    private readonly SemaphoreSlim _send = new(1, 1);
    private readonly Task _receiving;

    private long _unread;
    private volatile IOException? _fault;
    private volatile bool _disposed;

    /// <param name="socket">The open socket.</param>
    /// <param name="readAhead">False: stop receiving while the reader is behind, so that the network pushes back on the sender.
    /// True, for a browser, which queues what arrives whether or not it is asked for: keep receiving, and drop the connection
    /// when more than <paramref name="limit"/> bytes wait.</param>
    /// <param name="limit">The most unread bytes when reading ahead.</param>
    internal WebSocketTransport(WebSocket socket, bool readAhead, int limit)
    {
        _socket = socket;
        _readAhead = readAhead;
        _limit = limit;
        _received = new Pipe(readAhead
            ? new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0, useSynchronizationContext: false)
            : new PipeOptions(pauseWriterThreshold: 2 * MessageSize, resumeWriterThreshold: MessageSize, useSynchronizationContext: false));
        _receiving = ReceiveLoopAsync();
    }

    public override bool CanRead => !_disposed;

    public override bool CanWrite => !_disposed;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    private async Task ReceiveLoopAsync()
    {
        PipeWriter writer = _received.Writer;
        try
        {
            while (true)
            {
                Memory<byte> memory = writer.GetMemory(16 * 1024);
                ValueWebSocketReceiveResult received = await _socket.ReceiveAsync(memory, CancellationToken.None).ConfigureAwait(false);
                if (received.MessageType == WebSocketMessageType.Close)
                {
                    if (_socket.CloseStatus is { } status and not (WebSocketCloseStatus.NormalClosure or WebSocketCloseStatus.Empty))
                    {
                        _fault = new IOException($"The WebSocket was closed with status {(int)status}.");
                    }

                    break;
                }

                if (received.MessageType != WebSocketMessageType.Binary)
                {
                    _fault = new IOException("The WebSocket peer sent a text message; SSH travels in binary messages only.");
                    _socket.Abort();
                    break;
                }

                // After disposal, what still arrives ahead of the peer's close is dropped.
                if (_disposed || received.Count == 0)
                {
                    continue;
                }

                if (_readAhead && Interlocked.Add(ref _unread, received.Count) > _limit)
                {
                    _fault = new IOException($"The WebSocket peer sent more than {_limit} bytes that nothing has read.");
                    _socket.Abort();
                    break;
                }

                writer.Advance(received.Count);
                await writer.FlushAsync().ConfigureAwait(false);

                // A browser has one thread: give the reader its turn when it is falling behind.
                if (_readAhead && Interlocked.Read(ref _unread) > MessageSize)
                {
                    await Task.Yield();
                }
            }
        }
        catch (Exception ex)
        {
            // Whatever ended the socket, a browser's own errors included, is a lost connection and never an end of data.
            _fault = new IOException("The WebSocket connection was lost.", ex);
        }

        await writer.CompleteAsync().ConfigureAwait(false);
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        PipeReader reader = _received.Reader;
        while (true)
        {
            ReadResult result = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            ReadOnlySequence<byte> data = result.Buffer;
            ObjectDisposedException.ThrowIf(_disposed, this);
            int count = (int)Math.Min(data.Length, buffer.Length);
            if (count > 0 || (!data.IsEmpty && buffer.IsEmpty))
            {
                data.Slice(0, count).CopyTo(buffer.Span);
                reader.AdvanceTo(data.GetPosition(count));
                if (_readAhead)
                {
                    Interlocked.Add(ref _unread, -count);
                }

                return count;
            }

            reader.AdvanceTo(data.Start, data.End);
            if (result.IsCompleted && data.IsEmpty)
            {
                return _fault is { } fault ? throw new IOException(fault.Message, fault) : 0;
            }
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Sends as binary messages of at most 64 KiB, as proxies often limit them. Cancelling a send that has started
    /// aborts the socket: part of a message cannot be taken back.</summary>
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _send.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (!buffer.IsEmpty)
            {
                ReadOnlyMemory<byte> message = buffer[..Math.Min(buffer.Length, MessageSize)];
                await _socket.SendAsync(message, WebSocketMessageType.Binary, endOfMessage: true, cancellationToken).ConfigureAwait(false);
                buffer = buffer[message.Length..];
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new IOException("The WebSocket connection was lost while sending.", ex);
        }
        finally
        {
            _send.Release();
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException("A WebSocket transport is asynchronous only.");

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException("A WebSocket transport is asynchronous only.");

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Closes the WebSocket with status 1000 and waits briefly for the peer's answer.</summary>
    public override async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        // Wake a pending read, and a receive loop that waits for the reader.
        _received.Reader.CancelPendingRead();
        _received.Writer.CancelPendingFlush();
        try
        {
            using var deadline = new CancellationTokenSource(CloseTimeout);
            if (_socket.State is WebSocketState.Open or WebSocketState.CloseReceived
                && await _send.WaitAsync(CloseTimeout).ConfigureAwait(false))
            {
                try
                {
                    await _socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, deadline.Token).ConfigureAwait(false);
                }
                finally
                {
                    _send.Release();
                }

                await _receiving.WaitAsync(deadline.Token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // A socket that will not close cleanly is aborted below.
        }

        Abort();
        await base.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Without a close handshake; <see cref="DisposeAsync"/> does one.</summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _received.Reader.CancelPendingRead();
            _received.Writer.CancelPendingFlush();
            Abort();
        }

        base.Dispose(disposing);
    }

    private void Abort()
    {
        if (_socket.State != WebSocketState.Closed)
        {
            _socket.Abort();
        }

        _socket.Dispose();
    }
}
