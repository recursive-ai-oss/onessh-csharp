namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>The transport of a connection that runs through a jump host. A failure of the tunnel names the hop.</summary>
internal sealed class JumpTransport(SshTunnelStream tunnel, int hop, string host, int port) : Stream
{
    public override bool CanRead => tunnel.CanRead;

    public override bool CanWrite => tunnel.CanWrite;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        try
        {
            return await tunnel.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (SshDisconnectedException ex)
        {
            throw Lost(ex);
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        try
        {
            await tunnel.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (SshDisconnectedException ex)
        {
            throw Lost(ex);
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => tunnel.FlushAsync(cancellationToken);

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => tunnel.Read(buffer, offset, count);

    public override void Write(byte[] buffer, int offset, int count) => tunnel.Write(buffer, offset, count);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            tunnel.Dispose();
        }

        base.Dispose(disposing);
    }

    private SshJumpHostException Lost(SshDisconnectedException error) => new(hop, host, port, "lost the connection", error);
}
