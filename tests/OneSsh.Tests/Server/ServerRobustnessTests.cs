using RecursiveAI.OneSsh;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneSsh.Server;
using Xunit;

namespace OneSsh.Tests.Server;

public class ServerRobustnessTests
{
    private const int Cap = 4 * 1024 * 1024;

    // Reports the size it had at first, as a file does that grows while it is read.
    private sealed class Growing(byte[] content, long reportedLength) : MemoryStream(content, writable: false)
    {
        public override long Length => reportedLength;
    }

    [Fact]
    public void ReadingASmallKeyFileDoesNotAllocateTheCap()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "ssh-ed25519 AAAA\n");
            var file = new SharedFile<string>(path, Cap, Encoding.UTF8.GetString);

            // The best of several reads: a collection forced by another thread can add bytes to this thread's count.
            long least = long.MaxValue;
            for (int round = 0; round < 5; round++)
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                Assert.Equal("ssh-ed25519 AAAA\n", file.Load());
                least = Math.Min(least, GC.GetAllocatedBytesForCurrentThread() - before);
            }

            Assert.InRange(least, 0, 64 * 1024);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // Several pieces long, so that the comparison with what was parsed crosses their ends.
    [Theory]
    [InlineData(100_000, 0)]
    [InlineData(100_000, 40_000)]
    [InlineData(100_000, 99_999)]
    [InlineData(32_768, 32_767)]
    public void AFileThatDiffersInOneByteOrItsEndIsParsedAgain(int length, int at)
    {
        string path = Path.GetTempFileName();
        try
        {
            var content = new string('a', length).ToCharArray();
            File.WriteAllText(path, new string(content));
            DateTime written = File.GetLastWriteTimeUtc(path);
            var file = new SharedFile<string>(path, Cap, Encoding.UTF8.GetString);
            Assert.Same(file.Load(), file.Load());

            content[at] = 'b';
            foreach (string changed in new[] { new string(content), new string(content)[..^1], new string(content) + "c", "" })
            {
                File.WriteAllText(path, changed);
                File.SetLastWriteTimeUtc(path, written);
                Assert.Equal(changed, file.Load());
                Assert.Same(file.Load(), file.Load());
            }

            Assert.Equal(5, file.Parses);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(0, 0, 100, true)]
    [InlineData(100, 100, 100, true)]
    [InlineData(101, 101, 100, false)]
    [InlineData(5000, 10, 5000, true)]
    [InlineData(5001, 10, 5000, false)]
    [InlineData(100000, 0, 5000, false)]
    public void AFileIsReadWholeOrRefusedEvenWhenItGrows(int size, int reported, int cap, bool read)
    {
        var content = new byte[size];
        content.AsSpan().Fill((byte)'a');
        using var file = new Growing(content, reported);
        var taken = new MemoryStream();

        Exception? refused = Record.Exception(() => SharedFile<string>.Read(file, cap, chunk => taken.Write(chunk.Span)));

        Assert.Equal(read, refused is null);
        if (read)
        {
            Assert.Equal(content, taken.ToArray());
        }
        else
        {
            Assert.IsType<IOException>(refused);
        }

        Assert.InRange(file.Position, 0, cap + 1);
    }

    [Fact]
    public async Task TheListenerKeepsAcceptingAfterErrorsOfOneConnectionOrPassingShortages()
    {
        using var accepted = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var script = new Queue<SocketError?>(
        [
            SocketError.NetworkDown, SocketError.ProtocolOption, SocketError.ProtocolType, SocketError.HostDown,
            SocketError.HostUnreachable, SocketError.NetworkUnreachable, SocketError.OperationNotSupported,
            SocketError.ConnectionAborted, SocketError.AccessDenied, SocketError.TooManyOpenSockets,
            SocketError.NoBufferSpaceAvailable, SocketError.SocketError,
            null,
            SocketError.InvalidArgument,
        ]);
        int handled = 0;

        var e = await Assert.ThrowsAsync<SocketException>(() => SshServerListener.AcceptLoopAsync(
            _ => script.Dequeue() is { } error ? throw new SocketException((int)error) : ValueTask.FromResult(accepted),
            _ => handled++,
            CancellationToken.None));

        Assert.Equal(SocketError.InvalidArgument, e.SocketErrorCode);
        Assert.Equal(1, handled);
        Assert.Empty(script);
    }

    [Fact]
    public async Task ALastingErrorIsSlowedDownAndStillStops()
    {
        Assert.Equal(TimeSpan.Zero, SshServerListener.PauseAfter(16));
        Assert.Equal(TimeSpan.FromMilliseconds(1), SshServerListener.PauseAfter(17));
        Assert.Equal(TimeSpan.FromMilliseconds(100), SshServerListener.PauseAfter(24));
        Assert.Equal(TimeSpan.FromMilliseconds(100), SshServerListener.PauseAfter(int.MaxValue));

        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        int calls = 0;
        Task loop = SshServerListener.AcceptLoopAsync(
            _ =>
            {
                calls++;
                throw new SocketException((int)SocketError.TooManyOpenSockets);
            },
            _ => { },
            stop.Token);

        // It ends between two calls or in the pause after one, which throws.
        await loop.ContinueWith(static _ => { }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default)
            .WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.False(loop.IsFaulted);
        Assert.InRange(calls, 17, 40);
    }
}
