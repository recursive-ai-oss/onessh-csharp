using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Tests;
using Xunit;

namespace OneSsh.Tests.Server;

public class ServerAdmissionTests
{
    private static readonly IPEndPoint Client = new(IPAddress.Parse("192.0.2.7"), 4000);

    private sealed class Lease : IDisposable
    {
        private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public Task Closed => _closed.Task.WaitAsync(Servers.Patience);

        public void Dispose()
        {
            Interlocked.Increment(ref _count);
            _closed.TrySetResult();
        }
    }

    [Theory]
    [InlineData("refuses", "refused by the application")]
    [InlineData("throws", "InvalidOperationException")]
    [InlineData("waits", "grace time")]
    [InlineData("blocks", "grace time")]
    public async Task AConnectionNotAdmittedIsClosedAndAudited(string callback, string reason)
    {
        var sink = new Recorder();
        var late = new Lease();
        var answer = new TaskCompletionSource<IDisposable?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var unblock = new ManualResetEventSlim();
        EndPoint? seen = null;
        SshServerSettings settings = Servers.Settings(sink) with
        {
            Limits = SshLimits.Default with { AuthenticationTimeout = TimeSpan.FromMilliseconds(300) },
            AdmitConnection = (info, _) =>
            {
                seen = info.RemoteEndPoint;
                switch (callback)
                {
                    case "refuses":
                        return ValueTask.FromResult<IDisposable?>(null);
                    case "throws":
                        throw new InvalidOperationException();
                    case "blocks":
                        unblock.Wait(Servers.Patience, CancellationToken.None);
                        return ValueTask.FromResult<IDisposable?>(late);
                    default:
                        return new ValueTask<IDisposable?>(answer.Task);
                }
            },
        };
        using var transport = new LoopbackStream();

        await SshServer.ServeAsync(transport, settings, Client, TestContext.Current.CancellationToken)
            .WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);

        Assert.Equal(Client, seen);
        Assert.True(transport.IsDisposed);
        Assert.True(sink.Refused(reason));
        if (callback is "waits" or "blocks")
        {
            answer.SetResult(late);
            unblock.Set();
            await late.Closed;
            Assert.Equal(1, late.Count);
        }
    }

    [Fact]
    public async Task AnAdmittedConnectionIsToldOfItsEndOnceAndGetsWhatIsLeftOfTheGraceTime()
    {
        var lease = new Lease();
        TimeSpan grace = TimeSpan.FromSeconds(60);
        var server = new SshServerState(Servers.Settings(new Recorder()) with
        {
            Limits = SshLimits.Default with { AuthenticationTimeout = grace },
            AdmitConnection = async (_, token) =>
            {
                await Task.Delay(100, token);
                return lease;
            },
        });
        var engine = new ScriptedServerEngine();
        var connection = new ServerConnection(server, server.TryAdmit(out _)!, Client);
        var given = new TaskCompletionSource<TimeSpan>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task run = connection.RunAsync(
            left =>
            {
                given.SetResult(left);
                return engine;
            },
            engine.Transport,
            TestContext.Current.CancellationToken);

        Assert.InRange(await given.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken), TimeSpan.Zero, grace - TimeSpan.FromMilliseconds(50));
        Assert.Equal(0, lease.Count);
        engine.Cut();
        await Servers.Ended(run);
        Assert.Equal(1, lease.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWaitingCallbackHoldsUpNobodyElseAndAStopEndsIt(bool drain)
    {
        var sink = new Recorder();
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        SshServerSettings settings = Servers.Settings(sink) with
        {
            AdmitConnection = async (_, token) =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    waiting.SetResult();
                    await Task.Delay(Timeout.InfiniteTimeSpan, token);
                }

                return null;
            },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, TestContext.Current.CancellationToken);
        using var first = new TcpClient();
        await first.ConnectAsync(listener.LocalEndPoint, TestContext.Current.CancellationToken);
        await waiting.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);

        // The second is answered while the first waits.
        using var second = new TcpClient();
        await second.ConnectAsync(listener.LocalEndPoint, TestContext.Current.CancellationToken);
        Assert.Equal(0, await second.GetStream().ReadAsync(new byte[1], TestContext.Current.CancellationToken).AsTask()
            .WaitAsync(Servers.Patience, TestContext.Current.CancellationToken));

        Task stopped = drain
            ? listener.DrainAsync(TestContext.Current.CancellationToken)
            : listener.StopAsync(TestContext.Current.CancellationToken);
        await stopped.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        Assert.True(sink.Refused("refused by the application"));
    }

    [Fact]
    public async Task AConnectionBeingAdmittedCountsAsUnauthenticated()
    {
        var sink = new Recorder();
        var answer = new TaskCompletionSource<IDisposable?>(TaskCreationOptions.RunContinuationsAsynchronously);
        SshServerSettings settings = Servers.Settings(sink) with
        {
            ServerLimits = new() { MaxStartupsBegin = 1, MaxStartupsFull = 1 },
            AdmitConnection = (_, _) => new ValueTask<IDisposable?>(answer.Task),
        };
        using var first = new LoopbackStream();
        using var second = new LoopbackStream();
        Task waiting = SshServer.ServeAsync(first, settings, Client, TestContext.Current.CancellationToken);

        await SshServer.ServeAsync(second, settings, Client, TestContext.Current.CancellationToken)
            .WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);

        Assert.True(sink.Refused("too many unauthenticated connections"));
        answer.SetResult(null);
        await waiting.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
    }
}
