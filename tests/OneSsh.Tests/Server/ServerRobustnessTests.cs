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
    public async Task ReadingASmallKeyFileDoesNotAllocateTheCap()
    {
        using var file = new MemoryStream(Encoding.UTF8.GetBytes("ssh-ed25519 AAAA\n"));

        // The best of several reads: a collection forced by another thread can add bytes to this thread's count.
        long least = long.MaxValue;
        ValueTask<string?> read = default;
        for (int round = 0; round < 5; round++)
        {
            file.Position = 0;
            long before = GC.GetAllocatedBytesForCurrentThread();
            read = SshAuthenticators.ReadTextAsync(file, Cap, CancellationToken.None);
            least = Math.Min(least, GC.GetAllocatedBytesForCurrentThread() - before);
            Assert.True(read.IsCompletedSuccessfully);
        }

        Assert.Equal("ssh-ed25519 AAAA\n", await read);
        Assert.InRange(least, 0, 64 * 1024);
    }

    [Theory]
    [InlineData(0, 0, 100, true)]
    [InlineData(100, 100, 100, true)]
    [InlineData(101, 101, 100, false)]
    [InlineData(5000, 10, 5000, true)]
    [InlineData(5001, 10, 5000, false)]
    [InlineData(100000, 0, 5000, false)]
    public async Task AFileIsReadWholeOrRefusedEvenWhenItGrows(int size, int reported, int cap, bool read)
    {
        var content = new byte[size];
        content.AsSpan().Fill((byte)'a');
        using var file = new Growing(content, reported);

        string? text = await SshAuthenticators.ReadTextAsync(file, cap, CancellationToken.None);

        Assert.Equal(read ? new string('a', size) : null, text);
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
