using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>
/// A connection carried by one channel: what was opened with <see cref="SshConnection.OpenTcpAsync"/> or
/// <see cref="SshConnection.OpenUnixSocketAsync"/>. Asynchronous only.
/// </summary>
/// <remarks>
/// <para>A read returns 0 only after the other end sent end of file or closed. When the SSH connection is lost, bytes already
/// received are read first and then reads and writes throw <see cref="SshDisconnectedException"/>.</para>
/// <para><see cref="CompleteWrites"/> ends one direction. Disposing closes the connection and drops what was not read.</para>
/// <para>Unread data stops the other end once the channel's window is full; it does not hold up other channels.</para>
/// </remarks>
public sealed class SshTunnelStream : Stream
{
    private const string AsyncOnly = "This stream is asynchronous only; use ReadAsync, WriteAsync or CopyToAsync.";

    private readonly DriverChannel _channel;
    private volatile bool _disposed;
    private volatile bool _writesCompleted;

    private SshTunnelStream(DriverChannel channel) => _channel = channel;

    /// <inheritdoc/>
    public override bool CanRead => !_disposed;

    /// <inheritdoc/>
    public override bool CanWrite => !_disposed;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Completes when the channel is closed in both directions; faults when the connection is lost first.</summary>
    internal Task Completion => _channel.Completion;

    /// <summary>Sends end of file: the other end reads to the end, and can still send. Writing afterwards throws
    /// <see cref="InvalidOperationException"/>. Does nothing when the channel is already gone.</summary>
    public void CompleteWrites()
    {
        _writesCompleted = true;
        _channel.SendEof();
    }

    /// <inheritdoc/>
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _channel.Data.ReadAsync(buffer, cancellationToken);
    }

    /// <inheritdoc/>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc/>
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_writesCompleted)
        {
            throw new InvalidOperationException("The writes of this stream were completed.");
        }

        return _channel.WriteAsync(buffer, extendedDataType: null, cancellationToken);
    }

    /// <inheritdoc/>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Accepted bytes are already queued for sending; this reports a lost connection.</summary>
    public override Task FlushAsync(CancellationToken cancellationToken) =>
        !_disposed && _channel.Completion.IsFaulted ? _channel.Completion : Task.CompletedTask;

    /// <inheritdoc/>
    public override void Flush()
    {
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException(AsyncOnly);

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException(AsyncOnly);

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _channel.SendEof();
            _channel.Close();
        }

        base.Dispose(disposing);
    }

    /// <summary>Opens a channel of the type <paramref name="data"/> says and waits for the server to confirm it.</summary>
    internal static async Task<SshTunnelStream> OpenAsync(SshDriver driver, ChannelOpenData data, CancellationToken cancellationToken)
    {
        DriverChannel channel = await driver.InvokeCoreAsync(
            engine =>
            {
                uint id = engine.OpenChannel(data);

                // Attached before any reply can be processed.
                DriverChannel opening = driver.OpenStreams(id).Channel;
                opening.ChannelType = data.ChannelType;
                opening.AwaitOpen();
                return opening;
            },
            cancellationToken).ConfigureAwait(false);
        try
        {
            await channel.Opened.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            channel.Close();
            throw;
        }

        return new SshTunnelStream(channel);
    }

    /// <summary>The stream of a channel the server opened and we accepted.</summary>
    internal static SshTunnelStream Accepted(DriverChannel channel) => new(channel);
}
