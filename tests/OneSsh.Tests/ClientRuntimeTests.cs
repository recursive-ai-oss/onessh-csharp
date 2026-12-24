using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>The runtime and client over a scripted engine: flow, backpressure, loss, cancellation and disposal.</summary>
public class ClientRuntimeTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private sealed class Verifier(SshHostKeyStatus status = SshHostKeyStatus.Trusted) : ISshHostKeyVerifier
    {
        public SshHostKeyContext? Seen { get; private set; }

        public IReadOnlyList<string> Preferred { get; init; } = [];

        public IReadOnlyList<string> PreferredAlgorithms(string host, int port) => Preferred;

        public TaskCompletionSource<SshHostKeyDecision>? Hang { get; init; }

        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            Seen = context;
            return Hang is null ? new(new SshHostKeyDecision(status, "file:3")) : new(Hang.Task);
        }
    }

    private static SshClientSettings Settings(ISshHostKeyVerifier? verifier = null) => new()
    {
        Host = "example.test",
        UserName = "u",
        HostKeyVerifier = verifier ?? new Verifier(),
    };

    private static async Task<(SshConnection Connection, FakeEngine Engine, LoopbackStream Transport)> Connect(
        Action<FakeChannel, ChannelRequest>? onStart = null, SshClientSettings? settings = null)
    {
        var engine = new FakeEngine { OnStart = onStart };
        var transport = new LoopbackStream();
        SshConnection connection = await SshConnection.ConnectAsync(engine, transport, settings ?? Settings(), default).WaitAsync(Patience);
        return (connection, engine, transport);
    }

    private static async Task<long> Drain(Stream stream, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[64 * 1024];
        long total = 0;
        int count;
        while ((count = await stream.ReadAsync(buffer, cancellationToken)) > 0)
        {
            total += count;
        }

        return total;
    }

    [Fact]
    public async Task ConnectingVerifiesTheHostKeyAndProvidesThePasswordThenDisconnectsCleanly()
    {
        var verifier = new Verifier();
        var engine = new FakeEngine { Password = SshCredential.Password("secret") };
        var transport = new LoopbackStream();
        SshConnection connection = await SshConnection.ConnectAsync(engine, transport, Settings(verifier), default).WaitAsync(Patience);

        Assert.Equal("example.test", verifier.Seen!.Host);
        Assert.Equal("secret"u8.ToArray(), engine.ProvidedPassword);
        await connection.DisposeAsync().AsTask().WaitAsync(Patience);
        await connection.DisposeAsync().AsTask().WaitAsync(Patience);
        Assert.Equal(SshDisconnectReason.ByApplication, engine.Disconnected);
        Assert.True(engine.Disposed);
        Assert.True(transport.IsDisposed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => connection.ExecuteAsync("x"));
    }

    [Fact]
    public async Task AChannelWriteWaitsWhileTheTransportIsBehind()
    {
        (SshConnection connection, FakeEngine engine, LoopbackStream transport) = await Connect();
        await using SshConnection owned = connection;
        await using SshSession session = await connection.ExecuteAsync("x").WaitAsync(Patience);
        transport.Held = new(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Backlog = 512 * 1024;
        await session.SignalAsync("INT").WaitAsync(Patience);

        Task write = session.StandardInput.WriteAsync(new byte[1000]).AsTask();
        await Task.Delay(100);
        Assert.False(write.IsCompleted);

        transport.Held.SetResult();
        await write.WaitAsync(Patience);
        Assert.InRange(engine.Backlog, int.MinValue, 128 * 1024);
    }

    [Theory]
    [InlineData(SshHostKeyStatus.Unknown, typeof(SshHostKeyUnknownException))]
    [InlineData(SshHostKeyStatus.Mismatch, typeof(SshHostKeyMismatchException))]
    [InlineData(SshHostKeyStatus.Revoked, typeof(SshHostKeyMismatchException))]
    public async Task AnUntrustedHostKeyFailsTypedAndReleasesTheTransport(SshHostKeyStatus status, Type expected)
    {
        var engine = new FakeEngine { Password = SshCredential.Password("secret") };
        var transport = new LoopbackStream();

        Exception error = await Assert.ThrowsAnyAsync<SshHostKeyException>(
            () => SshConnection.ConnectAsync(engine, transport, Settings(new Verifier(status)), default).WaitAsync(Patience));

        Assert.IsType(expected, error);
        Assert.Null(engine.ProvidedPassword);
        Assert.True(transport.IsDisposed);
        Assert.True(engine.Disposed);
    }

    [Fact]
    public async Task AFailingCredentialCallbackSurfacesAsItself()
    {
        var engine = new FakeEngine { Password = new SshPasswordCredential(_ => throw new FormatException("no vault")) };

        await Assert.ThrowsAsync<FormatException>(
            () => SshConnection.ConnectAsync(engine, new LoopbackStream(), Settings(), default).WaitAsync(Patience));
        Assert.True(engine.Disposed);
    }

    [Fact]
    public async Task ConnectingCanBeCancelledWhileACallbackIgnoresTheToken()
    {
        var verifier = new Verifier { Hang = new() };
        var transport = new LoopbackStream();
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => SshConnection.ConnectAsync(new FakeEngine(), transport, Settings(verifier), cancel.Token).WaitAsync(Patience));

        Assert.True(transport.IsDisposed);
        verifier.Hang.SetResult(new SshHostKeyDecision(SshHostKeyStatus.Trusted));
    }

    [Fact]
    public async Task ADeadlineOfTheEngineRunsOnTheGivenClockEvenWhileACallbackHangs()
    {
        var time = new ManualTime();
        var engine = new FakeEngine { NextDeadline = TimeSpan.FromSeconds(120) };
        Task<SshConnection> connecting = SshConnection.ConnectAsync(
            engine, new LoopbackStream(), Settings(new Verifier { Hang = new() }) with { TimeProvider = time }, default);

        Assert.True(SpinWait.SpinUntil(() => time.HasTimerDue, Patience));
        time.Advance(TimeSpan.FromSeconds(121));

        var error = await Assert.ThrowsAsync<SshDisconnectedException>(() => connecting.WaitAsync(Patience));
        Assert.Contains("timed out", error.Description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunReturnsOutputErrorAndExitStatus()
    {
        (SshConnection connection, FakeEngine engine, _) = await Connect((channel, _) =>
        {
            channel.StdoutBytes = "out\n"u8.ToArray();
            channel.StderrLeft = 3;
            channel.WaitForEof = true;
            channel.Finish = c =>
            {
                c.Exit(7);
                c.Close();
            };
        });
        await using (connection)
        {
            SshResult result = await connection.RunAsync("do it").WaitAsync(Patience);

            Assert.Equal("out\n", result.StandardOutput);
            Assert.Equal(3, result.StandardErrorBytes.Length);
            Assert.Equal(7, result.ExitStatus);
            Assert.Null(result.ExitSignal);
            Assert.Equal(1, engine.Eofs);
            var exec = Assert.IsType<ExecRequest>(Assert.Single(engine.Channels[0].Requests));
            Assert.Equal("do it"u8.ToArray(), exec.Command.ToArray());
        }
    }

    [Fact]
    public async Task RunReportsAnExitSignal()
    {
        (SshConnection connection, _, _) = await Connect((channel, _) => channel.Finish = c =>
        {
            c.Signal("KILL");
            c.Close();
        });
        await using (connection)
        {
            SshResult result = await connection.RunAsync("x").WaitAsync(Patience);

            Assert.Null(result.ExitStatus);
            Assert.Equal("KILL", result.ExitSignal);
            Assert.False(result.IsSuccess);
        }
    }

    [Fact]
    public async Task RunRefusesToCollectMoreThanTheLimit()
    {
        (SshConnection connection, _, _) = await Connect(
            (channel, _) => channel.StdoutLeft = long.MaxValue,
            Settings() with { MaxCollectedOutputBytes = 1_000_000 });
        await using (connection)
        {
            await Assert.ThrowsAsync<SshOutputLimitException>(() => connection.RunAsync("yes").WaitAsync(Patience));
        }
    }

    [Fact]
    public async Task LinesAreSplitAndTheLastNeedNotEnd()
    {
        (SshConnection connection, _, _) = await Connect((channel, _) =>
        {
            channel.StdoutBytes = Encoding.UTF8.GetBytes("a\r\n\nbé\n" + new string('x', 100_000) + "\nlast");
            channel.StderrLeft = 2_000_000;
            channel.Finish = c =>
            {
                c.Exit(0);
                c.Close();
            };
        });
        await using (connection)
        {
            var lines = new List<string>();
            await foreach (string line in connection.RunLinesAsync("x"))
            {
                lines.Add(line);
            }

            Assert.Equal(["a", "", "bé", new string('x', 100_000), "last"], lines);
        }
    }

    [Fact]
    public async Task RefusedEnvironmentNamesAreListedAndARefusedCommandThrows()
    {
        (SshConnection connection, FakeEngine engine, _) = await Connect((channel, _) => channel.Finish = c => c.Close());
        engine.Grants = request => request is not EnvRequest { Name: "B" } and not SubsystemRequest;
        await using (connection)
        {
            var command = new SshCommand("x")
            {
                Environment = new Dictionary<string, string> { ["B"] = "2", ["A"] = "1", ["C"] = "3" },
            };
            await using SshSession session = await connection.ExecuteAsync(command).WaitAsync(Patience);

            Assert.Equal(["B"], session.RefusedEnvironment);
            var refused = await Assert.ThrowsAsync<SshRequestRefusedException>(() => connection.OpenSubsystemAsync("sftp").WaitAsync(Patience));
            Assert.Equal("subsystem", refused.RequestType);

            engine.RefuseOpen = true;
            var open = await Assert.ThrowsAsync<SshChannelOpenException>(() => connection.ExecuteAsync("y").WaitAsync(Patience));
            Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, open.Reason);
        }
    }

    [Fact]
    public async Task GigabytesMoveInAllThreeDirectionsAtOnceInConstantMemory()
    {
        const long Each = 1L << 30;
        (SshConnection connection, FakeEngine engine, _) = await Connect((channel, _) =>
        {
            channel.StdoutLeft = Each;
            channel.StderrLeft = Each;
        });
        await using (connection)
        {
            await using SshSession session = await connection.ExecuteAsync("x").WaitAsync(Patience);
            FakeChannel channel = engine.Channels[0];
            long peak = 0;

            Task write = Task.Run(async () =>
            {
                byte[] block = new byte[1 << 20];
                for (int i = 0; i < Each / block.Length; i++)
                {
                    await session.StandardInput.WriteAsync(block);
                    if (i % 16 == 0)
                    {
                        peak = Math.Max(peak, GC.GetTotalMemory(forceFullCollection: false));
                    }
                }

                channel.Finish = c => c.Close();
                await session.StandardInput.DisposeAsync();
            });
            Task<long> output = Task.Run(() => Drain(session.StandardOutput));
            Task<long> error = Task.Run(() => Drain(session.StandardError));
            await Task.WhenAll(write, output, error).WaitAsync(TimeSpan.FromMinutes(5));

            Assert.Equal(Each, await output);
            Assert.Equal(Each, await error);
            Assert.Equal(Each, channel.Received);
            Assert.True(peak < 512L << 20, $"the heap reached {peak} bytes");
        }
    }

    [Fact]
    public async Task UnreadStandardErrorStallsStandardOutputUnlessItIsCapped()
    {
        static void Script(FakeChannel channel, ChannelRequest request)
        {
            channel.StderrLeft = 4 * FakeEngine.Window;
            channel.StdoutLeft = 1000;
            channel.Finish = c => c.Close();
        }

        (SshConnection connection, _, _) = await Connect(Script);
        await using (connection)
        {
            await using SshSession lossless = await connection.ExecuteAsync("x").WaitAsync(Patience);
            Task<long> output = Drain(lossless.StandardOutput);
            await Task.Delay(200);
            Assert.False(output.IsCompleted);
            Assert.Equal(4 * FakeEngine.Window, await Drain(lossless.StandardError).WaitAsync(Patience));
            Assert.Equal(1000, await output.WaitAsync(Patience));
            Assert.False(lossless.IsStandardErrorTruncated);

            await using SshSession capped = await connection.ExecuteAsync(new SshCommand("x") { StandardErrorBufferLimit = 100 }).WaitAsync(Patience);
            Assert.Equal(1000, await Drain(capped.StandardOutput).WaitAsync(Patience));
            Assert.Equal(100, await Drain(capped.StandardError).WaitAsync(Patience));
            Assert.True(capped.IsStandardErrorTruncated);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALostConnectionThrowsEverywhereAndNeverLooksLikeEndOfOutput(bool transportFails)
    {
        (SshConnection connection, FakeEngine engine, LoopbackStream transport) = await Connect((channel, _) => channel.StdoutBytes = [1, 2, 3]);
        await using (connection)
        {
            await using SshSession session = await connection.ExecuteAsync("x").WaitAsync(Patience);
            byte[] buffer = new byte[10];
            Assert.Equal(3, await session.StandardOutput.ReadAsync(buffer).AsTask().WaitAsync(Patience));

            engine.Stall = true;
            Task<int> output = session.StandardOutput.ReadAsync(buffer).AsTask();
            Task<int> error = session.StandardError.ReadAsync(buffer).AsTask();
            Task write = session.StandardInput.WriteAsync(new byte[2 * FakeEngine.Window]).AsTask();
            Task<SshExit> exit = session.WaitForExitAsync();
            await Task.Delay(100);
            Assert.False(write.IsCompleted);

            if (transportFails)
            {
                transport.ReadError = new IOException("reset");
            }

            transport.Cut();

            foreach (Task task in new Task[] { output, error, write, exit })
            {
                var lost = await Assert.ThrowsAsync<SshDisconnectedException>(() => task.WaitAsync(Patience));
                Assert.Equal(SshDisconnectReason.ConnectionLost, lost.Reason);
            }

            await Assert.ThrowsAsync<SshDisconnectedException>(() => session.StandardOutput.ReadAsync(buffer).AsTask());
            await Assert.ThrowsAsync<SshDisconnectedException>(() => session.StandardInput.WriteAsync(new byte[1]).AsTask());
            await Assert.ThrowsAsync<SshDisconnectedException>(() => session.StandardInput.FlushAsync());
            await Assert.ThrowsAsync<SshDisconnectedException>(() => connection.ExecuteAsync("y"));
            await session.StandardInput.DisposeAsync();
        }
    }

    [Fact]
    public async Task CancellationStopsOneOperationOnly()
    {
        (SshConnection connection, FakeEngine engine, _) = await Connect((channel, _) => channel.Echo = true);
        await using (connection)
        {
            await using SshSession session = await connection.ExecuteAsync("cat").WaitAsync(Patience);
            byte[] buffer = new byte[10];
            using var cancel = new CancellationTokenSource(50);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => session.StandardOutput.ReadAsync(buffer, cancel.Token).AsTask().WaitAsync(Patience));
            using var cancelExit = new CancellationTokenSource(50);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => session.WaitForExitAsync(cancelExit.Token).WaitAsync(Patience));

            await session.StandardInput.WriteAsync("hi"u8.ToArray()).AsTask().WaitAsync(Patience);
            Assert.Equal(2, await session.StandardOutput.ReadAsync(buffer).AsTask().WaitAsync(Patience));

            engine.Stall = true;
            using var cancelWrite = new CancellationTokenSource(50);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => session.StandardInput.WriteAsync(new byte[2 * FakeEngine.Window], cancelWrite.Token).AsTask().WaitAsync(Patience));
        }
    }

    [Fact]
    public async Task DisposingStandardInputSendsEndOfFileOnlyAndDisposingASessionLeavesTheOthers()
    {
        (SshConnection connection, FakeEngine engine, _) = await Connect((channel, _) => channel.Echo = true);
        await using (connection)
        {
            SshSession first = await connection.ExecuteAsync("cat").WaitAsync(Patience);
            SshSession second = await connection.ExecuteAsync("cat").WaitAsync(Patience);

            await first.StandardInput.DisposeAsync();
            first.StandardInput.Dispose();
            Assert.Equal(1, engine.Eofs);
            Assert.False(engine.Channels[0].CloseReceived);

            byte[] buffer = new byte[10];
            Task<int> pending = first.StandardOutput.ReadAsync(buffer).AsTask();
            Task<SshExit> exit = first.WaitForExitAsync();
            await first.DisposeAsync();
            await first.DisposeAsync();
            Assert.True(engine.Channels[0].CloseReceived);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => pending.WaitAsync(Patience));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => exit.WaitAsync(Patience));

            await second.StandardInput.WriteAsync("still"u8.ToArray()).AsTask().WaitAsync(Patience);
            Assert.Equal(5, await second.StandardOutput.ReadAsync(buffer).AsTask().WaitAsync(Patience));
            await second.DisposeAsync();
        }
    }

    [Fact]
    public async Task AnAcceptedChannelClosesAtOnceAndOneStillOpeningClosesWhenConfirmed()
    {
        (SshConnection connection, FakeEngine engine, _) = await Connect();
        await using (connection)
        {
            using var cancel = new CancellationTokenSource();
            engine.HoldOpen = true;
            Task<SshSession> opening = connection.ExecuteAsync("x", cancel.Token);
            await cancel.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening.WaitAsync(Patience));
            Assert.False(engine.Channels[0].CloseReceived);

            engine.ConfirmOpen(0);
            engine.HoldOpen = false;
            await using SshSession next = await connection.ExecuteAsync("y").WaitAsync(Patience);

            Assert.True(SpinWait.SpinUntil(() => engine.Channels[0].CloseReceived, Patience));
        }

        var server = new FakeEngine();
        server.Channels.Add(5, new FakeChannel(server, 5));
        await using var driver = new Runtime.SshDriver(server, new LoopbackStream(), new NoHandler(), TimeProvider.System, SshLimits.Default);
        driver.OpenStreams(5).Channel.Close();
        Assert.True(server.Channels[5].CloseReceived);
    }

    private sealed class NoHandler : Runtime.ISshEventHandler
    {
        public ValueTask HandleAsync(Protocol.SshEvent sshEvent, Runtime.SshDriver driver, CancellationToken cancellationToken) => default;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatWaitsWhenASessionIsDisposedThrowsWhicheverSideClosedFirst(bool serverFirst)
    {
        (SshConnection connection, FakeEngine engine, _) = await Connect();
        await using (connection)
        {
            engine.HoldClose = true;
            var session = (ClientSession)await connection.ExecuteAsync("x").WaitAsync(Patience);
            Task<int> read = session.StandardOutput.ReadAsync(new byte[10]).AsTask();
            Task<SshExit> exit = session.WaitForExitAsync();

            if (serverFirst)
            {
                // Holding the channel lock keeps both waits from returning between the server's close and the disposal.
                lock (session.Channel.Gate)
                {
                    session.Channel.OnEof();
                    session.Channel.OnClosed();
                    DisposeNow(session);
                }
            }
            else
            {
                // The server never answers the close: disposal alone has to end the waits.
                await session.DisposeAsync();
            }

            await Assert.ThrowsAsync<ObjectDisposedException>(() => read.WaitAsync(Patience));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => exit.WaitAsync(Patience));
        }
    }

    // A session's disposal only queues the close, so it completes before returning and can run under a lock.
    private static void DisposeNow(SshSession session) => Assert.True(session.DisposeAsync().AsTask().IsCompletedSuccessfully);

    [Theory]
    [InlineData(3u, null)]
    [InlineData(null, "TERM")]
    [InlineData(null, null)]
    public async Task LinesOfAFailedCommandEndWithAnException(uint? status, string? signal)
    {
        (SshConnection connection, _, _) = await Connect((channel, _) =>
        {
            channel.StdoutBytes = "one\ntwo\n"u8.ToArray();
            channel.StderrLeft = 100_000;
            channel.Finish = c =>
            {
                if (status is { } code)
                {
                    c.Exit(code);
                }
                else if (signal is not null)
                {
                    c.Signal(signal);
                }

                c.Close();
            };
        });
        await using (connection)
        {
            var lines = new List<string>();
            var failed = await Assert.ThrowsAsync<SshExitException>(async () =>
            {
                await foreach (string line in connection.RunLinesAsync("x"))
                {
                    lines.Add(line);
                }
            });

            Assert.Equal(["one", "two"], lines);
            Assert.Equal((int?)status, failed.Result.ExitStatus);
            Assert.Equal(signal, failed.Result.ExitSignal);
            Assert.Equal(64 * 1024, failed.Result.StandardErrorBytes.Length);

            // Stopping early says nothing about how the command ends.
            await foreach (string line in connection.RunLinesAsync("x"))
            {
                break;
            }
        }
    }

    [Fact]
    public async Task AGlobalRequestThatWantsAReplyIsRefused()
    {
        var engine = new FakeEngine();
        engine.OnStart = (channel, _) =>
        {
            engine.Raise(new Protocol.GlobalRequestReceived(new TcpipForwardRequest("localhost", 1), wantReply: true));
            engine.Raise(new Protocol.GlobalRequestReceived(new TcpipForwardRequest("localhost", 2), wantReply: false));
            engine.Raise(new Protocol.GlobalRequestReceived(new TcpipForwardRequest("localhost", 3), wantReply: true));
            channel.Finish = c => c.Close();
        };
        await using SshConnection connection = await SshConnection.ConnectAsync(engine, new LoopbackStream(), Settings(), default).WaitAsync(Patience);

        await connection.RunAsync("x").WaitAsync(Patience);

        Assert.Equal([false, false], engine.GlobalReplies);
    }

    [Fact]
    public async Task NothingIsAskedOrAnsweredOnceTheConnectionIsOver()
    {
        int asked = 0;
        var ended = new SshDisconnectedException(SshDisconnectReason.TooManyConnections, "go away", byPeer: true);
        var engine = new FakeEngine
        {
            Password = new SshPasswordCredential(_ =>
            {
                asked++;
                return ValueTask.FromResult("secret"u8.ToArray());
            }),
            EndAfterPasswordQuestion = ended,
        };

        var error = await Assert.ThrowsAsync<SshDisconnectedException>(
            () => SshConnection.ConnectAsync(engine, new LoopbackStream(), Settings(), default).WaitAsync(Patience));

        Assert.Same(ended, error);
        Assert.Equal(0, asked);
        Assert.Null(engine.ProvidedPassword);
    }

    [Fact]
    public async Task TheHostKeyIsJudgedWithTheSettingsAuthoritiesAndTheKnownKindsAreOfferedFirst()
    {
        var verifier = new Verifier { Preferred = ["rsa-sha2-256"] };
        SshClientSettings settings = Settings(verifier);

        var offer = SshConnection.OfferFor(settings);
        (SshConnection connection, _, _) = await Connect(settings: settings);
        await using (connection)
        {
            Assert.Equal("rsa-sha2-256", offer.HostKey[0]);
            Assert.Equal(settings.Algorithms.HostKey.Order(), offer.HostKey.Order());
            Assert.Equal(settings.Algorithms.CertificateAuthority, verifier.Seen!.CertificateAuthorityAlgorithms);
            Assert.NotNull(verifier.Seen.Time);
        }
    }

    [Fact]
    public async Task DisposingTheConnectionCompletesWithEverythingInFlight()
    {
        (SshConnection connection, FakeEngine engine, LoopbackStream transport) = await Connect((channel, _) => channel.StdoutBytes = []);
        SshSession session = await connection.ExecuteAsync("x").WaitAsync(Patience);
        engine.Stall = true;
        Task read = session.StandardOutput.ReadAsync(new byte[1]).AsTask();
        Task write = session.StandardInput.WriteAsync(new byte[2 * FakeEngine.Window]).AsTask();
        Task exit = session.WaitForExitAsync();

        await connection.DisposeAsync().AsTask().WaitAsync(Patience);

        foreach (Task task in new[] { read, write, exit })
        {
            await Assert.ThrowsAsync<SshDisconnectedException>(() => task.WaitAsync(Patience));
        }

        Assert.True(transport.IsDisposed);
        await session.DisposeAsync();
    }
}

/// <summary>A clock that only moves when told to.</summary>
internal sealed class ManualTime : TimeProvider
{
    private readonly List<Timer> _timers = [];
    private long _ticks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => Interlocked.Read(ref _ticks);

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new Timer(this, callback, state);
        lock (_timers)
        {
            _timers.Add(timer);
        }

        timer.Change(dueTime, period);
        return timer;
    }

    public bool HasTimerDue
    {
        get
        {
            lock (_timers)
            {
                return _timers.Any(t => t.Due != long.MaxValue);
            }
        }
    }

    public void Advance(TimeSpan by)
    {
        long now = Interlocked.Add(ref _ticks, by.Ticks);
        Timer[] due;
        lock (_timers)
        {
            due = [.. _timers.Where(t => t.Due <= now)];
        }

        foreach (Timer timer in due)
        {
            timer.Fire();
        }
    }

    private sealed class Timer(ManualTime time, TimerCallback callback, object? state) : ITimer
    {
        public long Due { get; private set; } = long.MaxValue;

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            Due = dueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : time.GetTimestamp() + dueTime.Ticks;
            return true;
        }

        public void Fire()
        {
            Due = long.MaxValue;
            callback(state);
        }

        public void Dispose() => Due = long.MaxValue;

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
