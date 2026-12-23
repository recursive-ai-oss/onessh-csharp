using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Tests.Scp;

// A server may say what is wrong and close before the client's next write. What it said still reaches the caller.
public sealed class ScpClosedEarlyTests
{
    [Fact]
    public async Task ADownloadReportsTheErrorOfAServerThatHasAlreadyClosed()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var reader = new ScpReader(Said("\u0001no such file\n"));
        var writer = new ScpWriter(new ClosingStream(writesTaken: 0));

        // A download begins by writing.
        var error = await Assert.ThrowsAsync<SshScpException>(
            () => SshConnection.TransferAsync(reader, writer, () => writer.WriteSuccessAsync(token).AsTask(), token));

        Assert.Equal("The server reported: no such file", error.Message);
    }

    [Theory]
    [InlineData(1)] // At the file's record.
    [InlineData(2)] // In its content.
    public async Task AnUploadReportsTheErrorThatCameBeforeTheClose(int writesTaken)
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        // Ready, then (for the content) the record taken, then the error.
        var reader = new ScpReader(Said(new string('\0', writesTaken) + "\u0002disk full\n"));
        var writer = new ScpWriter(new ClosingStream(writesTaken: writesTaken - 1));
        var source = new ScpSource(reader, writer, new ScpOptions());

        var error = await Assert.ThrowsAsync<SshScpException>(() => SshConnection.TransferAsync(
            reader, writer, () => source.SendStreamAsync(new MemoryStream(new byte[3]), 3, "f", token), token));

        Assert.Equal("The server reported: disk full", error.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("C0644 1 f\n")]
    [InlineData("\u0001cut off")]
    public async Task AServerThatClosedWithoutSayingWhyIsReportedAsClosed(string said)
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var reader = new ScpReader(Said(said));
        var writer = new ScpWriter(new ClosingStream(writesTaken: 0));

        var error = await Assert.ThrowsAsync<SshScpException>(
            () => SshConnection.TransferAsync(reader, writer, () => writer.WriteSuccessAsync(token).AsTask(), token));

        Assert.Equal("The server closed the transfer.", error.Message);
    }

    private static MemoryStream Said(string text) => new(Encoding.UTF8.GetBytes(text));

    // Takes so many writes, then fails as a channel the server has closed does.
    private sealed class ClosingStream(int writesTaken) : MemoryStream
    {
        private int _left = writesTaken;

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _left-- > 0 ? default : throw new IOException("The SSH channel is closed.");
    }
}
