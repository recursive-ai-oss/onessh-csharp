using System.Buffers;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>Receives the events of one connection that the driver does not handle itself. Calls are made one at a time, outside the
/// engine's lock; the next event waits for the returned task, so long work (a session handler) is started, not awaited. The token is
/// cancelled when the connection is being torn down; the driver then stops waiting for the task.</summary>
internal interface ISshEventHandler
{
    ValueTask HandleAsync(SshEvent sshEvent, SshDriver driver, CancellationToken cancellationToken);
}

/// <summary>
/// Runs one <see cref="SshEngine"/> over a duplex stream: moves bytes, calls <see cref="SshEngine.Advance"/> at deadlines, owns
/// buffering and backpressure. Used by the client and the server alike.
/// <para>Channel data, window, end-of-file and close events of a channel that has streams are consumed by the driver; every other
/// event goes to the handler.</para>
/// </summary>
/// <remarks>
/// <para>One lock guards the engine and all channel state; nothing is awaited while it is held. Three things move the engine: the
/// pump (reads and events), the writer (output) and a timer (deadlines).</para>
/// <para>A channel's streams must be attached with <see cref="OpenStreams"/> before its data is processed: in the same
/// <see cref="InvokeAsync{T}"/> call that opens it, or from the handler before it returns.</para>
/// </remarks>
internal sealed class SshDriver : IAsyncDisposable
{
    private const int ReadBufferSize = 64 * 1024;
    private const int WriteChunkSize = 64 * 1024;

    // Reading stops when this much more than the buffer limit waits to be written: channel data is held to the limit by the engine,
    // so only a peer that floods requests and never reads the replies gets this far.
    private const int OutputSlack = 1024 * 1024;

    // Channel writes wait while this much is sealed and not yet written, and go on once half of it is left. Without the wait a
    // fast writer seals the peer's whole window first, holding the lock the write loop needs, and only then is anything sent.
    private const int SendHighWater = 256 * 1024;

    // How long teardown waits for the last bytes, and a failed write waits for the peer's parting words.
    private static readonly TimeSpan TeardownTimeout = TimeSpan.FromSeconds(2);

    private readonly IProtocolEngine _engine;
    private readonly Stream _transport;
    private readonly ISshEventHandler _handler;
    private readonly TimeProvider _time;
    private readonly long _origin;
    private readonly long _outputLimit;
    private readonly Dictionary<uint, DriverChannel> _channels = [];
    private readonly Signal _pumpSignal = new();
    private readonly Signal _writeSignal = new();

    // Cancelled when the connection is being torn down (handler waits) and when I/O must stop. Never disposed: they own no timer,
    // and abandoned operations may still look at them.
    private readonly CancellationTokenSource _closing = new();
    private readonly CancellationTokenSource _io = new();
    private readonly ITimer _timer;

    private TimeSpan? _armed;
    private Task? _run;
    private Exception? _fault;
    private Exception? _transportError;
    private bool _closedByUs;
    private bool _disposed;
    private bool _engineDisposed;
    private bool _closedEventSeen;
    private bool _stopWriter;

    public SshDriver(SshEngine engine, Stream transport, ISshEventHandler handler, TimeProvider timeProvider)
        : this(new EngineAdapter(engine), transport, handler, timeProvider, SshLimits.Default)
    {
    }

    public SshDriver(SshEngine engine, Stream transport, ISshEventHandler handler, TimeProvider timeProvider, SshLimits limits)
        : this(new EngineAdapter(engine), transport, handler, timeProvider, limits)
    {
    }

    internal SshDriver(IProtocolEngine engine, Stream transport, ISshEventHandler handler, TimeProvider timeProvider, SshLimits limits)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(limits);
        _engine = engine;
        _transport = transport;
        _handler = handler;
        _time = timeProvider;
        _origin = timeProvider.GetTimestamp();
        _outputLimit = (long)limits.MaxBufferedBytes + OutputSlack;
        _timer = timeProvider.CreateTimer(static state => ((SshDriver)state!).OnDeadline(), this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>The lock that guards the engine and channel state.</summary>
    internal Lock Gate { get; } = new();

    /// <summary>The engine, for callers that hold <see cref="Gate"/> and call <see cref="AfterEngineCall"/> when done.</summary>
    internal IProtocolEngine Engine => _engine;

    /// <summary>Whether enough sealed output waits to be written that channel writes should wait for the write loop, which
    /// wakes them. Read under <see cref="Gate"/>.</summary>
    internal bool IsOutputBackedUp => _engine.Output.Length >= SendHighWater;

    private TimeSpan Now => _time.GetElapsedTime(_origin);

    /// <summary>Set when a socket transport is to be read out before it is closed (<see cref="SocketLinger"/>). A server's
    /// listener does that itself, once the connection has given up its place among those not yet authenticated.</summary>
    public bool Lingers { get; init; }

    /// <summary>Set when the engine limits how long a channel may be idle.</summary>
    public bool TracksIdleChannels { get; init; }

    /// <summary>Tells the engine the time before a command of ours sends data, which is otherwise counted from the last time it
    /// was told. Called under <see cref="Gate"/>.</summary>
    internal void TellTime()
    {
        if (TracksIdleChannels)
        {
            _engine.Advance(Now);
            _pumpSignal.Set();
        }
    }

    /// <summary>Pumps until the connection closes. A connection that ends in an error throws its <see cref="SshException"/>; one
    /// closed from this side completes. Cancellation disconnects.</summary>
    public Task RunAsync(CancellationToken cancellationToken)
    {
        lock (Gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_run is not null)
            {
                throw new InvalidOperationException("The driver is already running.");
            }

            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _run = RunCoreAsync(started.Task, cancellationToken);
            started.SetResult();
            return _run;
        }
    }

    /// <summary>Runs <paramref name="command"/> with exclusive access to the engine, then flushes. Safe from any thread.</summary>
    public ValueTask<T> InvokeAsync<T>(Func<SshEngine, T> command, CancellationToken cancellationToken) =>
        InvokeCoreAsync(engine => command(((EngineAdapter)engine).Engine), cancellationToken);

    internal ValueTask<T> InvokeCoreAsync<T>(Func<IProtocolEngine, T> command, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (Gate)
        {
            ThrowIfClosed();
            try
            {
                return ValueTask.FromResult(command(_engine));
            }
            finally
            {
                AfterEngineCall();
                _pumpSignal.Set();
            }
        }
    }

    /// <summary>True once the connection is over: nothing can be asked of the engine any more.</summary>
    internal bool IsClosed
    {
        get
        {
            lock (Gate)
            {
                return _disposed || _engineDisposed || _engine.Phase == SshEnginePhase.Closed;
            }
        }
    }

    /// <summary>Gives the engine the answer to one of its events. Does nothing once the connection is over, so that a late answer
    /// does not replace the reason it ended.</summary>
    internal void Answer(Action<IProtocolEngine> answer)
    {
        lock (Gate)
        {
            if (IsClosed)
            {
                return;
            }

            try
            {
                answer(_engine);
            }
            finally
            {
                AfterEngineCall();
                _pumpSignal.Set();
            }
        }
    }

    /// <summary>Attaches streams to a channel being opened, or an open or accepted one. With
    /// <paramref name="errorBufferLimit"/>, extended data is credited to the window as it arrives, at most that many unread bytes
    /// are kept and the rest is dropped.</summary>
    public SshChannelStreams OpenStreams(uint channel, int? errorBufferLimit = null)
    {
        lock (Gate)
        {
            ThrowIfClosed();
            var state = new DriverChannel(this, channel, errorBufferLimit);
            if (!_channels.TryAdd(channel, state))
            {
                throw new InvalidOperationException("The channel already has streams.");
            }

            return new SshChannelStreams(state);
        }
    }

    /// <summary>The streams' state of a channel, or null. Valid for the handler of an event of that channel.</summary>
    internal DriverChannel? FindChannel(uint channel)
    {
        lock (Gate)
        {
            return _channels.GetValueOrDefault(channel);
        }
    }

    /// <summary>Disconnects. Does not wait; <see cref="DisposeAsync"/> does.</summary>
    public void Disconnect()
    {
        lock (Gate)
        {
            if (_engineDisposed)
            {
                return;
            }

            if (_engine.Phase is not (SshEnginePhase.Closed or SshEnginePhase.Initial))
            {
                _closedByUs = true;
                _engine.Disconnect(SshDisconnectReason.ByApplication, string.Empty);
                AfterEngineCall();
            }
            else if (_engine.Phase == SshEnginePhase.Initial)
            {
                _closedByUs = true;
            }

            _pumpSignal.Set();
        }

        _ = _closing.CancelAsync();
    }

    public async ValueTask DisposeAsync()
    {
        Task? run;
        lock (Gate)
        {
            _disposed = true;
            run = _run;
        }

        if (run is null)
        {
            await TeardownUnstartedAsync().ConfigureAwait(false);
            return;
        }

        Disconnect();

        // Every wait inside the run is cancellable or bounded, so this ends.
        await run.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _ = run.Exception;
    }

    private async Task TeardownUnstartedAsync()
    {
        lock (Gate)
        {
            if (_engineDisposed)
            {
                return;
            }

            _engineDisposed = true;
            _engine.Dispose();
            FailChannels(null);
        }

        await _timer.DisposeAsync().ConfigureAwait(false);
        await DisposeTransportAsync().ConfigureAwait(false);
    }

    /// <summary>The exception a channel operation throws once the connection is gone.</summary>
    private static SshDisconnectedException Lost(Exception? cause) => cause switch
    {
        SshDisconnectedException d => new SshDisconnectedException(d.Reason, d.Description, d.ByPeer, d.InnerException ?? d),
        SshProtocolException p => new SshDisconnectedException(p.Reason, p.Message, byPeer: false, p),
        null => new SshDisconnectedException(SshDisconnectReason.ByApplication, "the connection was closed", byPeer: false),
        _ => new SshDisconnectedException(SshDisconnectReason.ConnectionLost, cause.Message, byPeer: false, cause),
    };

    private void ThrowIfClosed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_engineDisposed || _engine.Phase == SshEnginePhase.Closed)
        {
            throw Lost(_fault);
        }
    }

    /// <summary>Called under <see cref="Gate"/> after anything touched the engine.</summary>
    internal void AfterEngineCall()
    {
        if (_engineDisposed)
        {
            return;
        }

        if (_engine.Output.Length > 0)
        {
            _writeSignal.Set();
        }

        TimeSpan? deadline = _engine.NextDeadline;
        if (deadline != _armed)
        {
            _armed = deadline;
            TimeSpan due = Timeout.InfiniteTimeSpan;
            if (deadline is { } at)
            {
                TimeSpan wait = at - Now;
                // At least a millisecond, so a deadline that does not move cannot spin; at most what a timer takes.
                due = wait < TimeSpan.FromMilliseconds(1) ? TimeSpan.FromMilliseconds(1)
                    : wait > TimeSpan.FromDays(24) ? TimeSpan.FromDays(24) : wait;
            }

            _timer.Change(due, Timeout.InfiniteTimeSpan);
        }
    }

    private void OnDeadline()
    {
        bool closed;
        lock (Gate)
        {
            if (_engineDisposed || _engine.Phase == SshEnginePhase.Closed)
            {
                return;
            }

            _armed = null;
            _engine.Advance(Now);
            AfterEngineCall();
            _pumpSignal.Set();
            closed = _engine.Phase == SshEnginePhase.Closed;
        }

        // A handler waiting on the user must not outlive an expired authentication deadline.
        if (closed)
        {
            _ = _closing.CancelAsync();
        }
    }

    private async Task RunCoreAsync(Task started, CancellationToken cancellationToken)
    {
        await started.ConfigureAwait(false);
        Task writer = Task.CompletedTask;
        try
        {
            await using (cancellationToken.UnsafeRegister(static state => ((SshDriver)state!).Disconnect(), this).ConfigureAwait(false))
            {
                lock (Gate)
                {
                    if (_closedByUs)
                    {
                        return;
                    }

                    _engine.Start(Now);
                    AfterEngineCall();
                }

                writer = WriteLoopAsync();
                await PumpAsync().ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            lock (Gate)
            {
                _fault ??= ex;
                if (!_engineDisposed && _engine.Phase is not (SshEnginePhase.Closed or SshEnginePhase.Initial))
                {
                    _engine.Disconnect(SshDisconnectReason.ByApplication, string.Empty);
                }
            }
        }
        finally
        {
            await TeardownAsync(writer).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (_fault is { } fault)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(fault);
        }
    }

    private async Task TeardownAsync(Task writer)
    {
        _ = _closing.CancelAsync();
        lock (Gate)
        {
            FailChannels(_fault);
            _stopWriter = true;
            _writeSignal.Set();
        }

        // Let the writer send what is queued, the disconnect message last.
        await writer.WaitAsync(TeardownTimeout, _time).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

        // Asked before the pending read is cancelled, which counts as an error of the transport.
        bool linger;
        lock (Gate)
        {
            linger = Lingers && writer.IsCompletedSuccessfully && _transportError is null;
        }

        await _io.CancelAsync().ConfigureAwait(false);
        if (linger && _transport is System.Net.Sockets.NetworkStream network)
        {
            await SocketLinger.DrainAsync(network.Socket).ConfigureAwait(false);
        }

        await DisposeTransportAsync().ConfigureAwait(false);
        await writer.WaitAsync(TeardownTimeout, _time).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _timer.DisposeAsync().ConfigureAwait(false);
        lock (Gate)
        {
            _engineDisposed = true;
            _engine.Dispose();
        }
    }

    private async Task DisposeTransportAsync()
    {
        try
        {
            await _transport.DisposeAsync().AsTask().WaitAsync(TeardownTimeout, _time).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or TimeoutException or System.Net.Sockets.SocketException or InvalidOperationException or NotSupportedException)
        {
            // Nothing to do about a transport that fails to close.
        }
    }

    private async Task PumpAsync()
    {
        // Pooled, because two 64 KiB arrays were most of what a connection allocated. Only the peer's bytes as they came off the
        // wire pass through it (nothing secret: decryption happens in the engine's own buffer).
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ReadBufferSize);
        Task<int>? read = null;
        bool endOfStream = false;
        while (true)
        {
            Task signal;
            lock (Gate)
            {
                _pumpSignal.Reset();
                signal = _pumpSignal.Task;
            }

            await DrainEventsAsync().ConfigureAwait(false);

            bool canRead;
            lock (Gate)
            {
                if (_closedEventSeen || _engine.Phase == SshEnginePhase.Closed)
                {
                    break;
                }

                canRead = read is null && !endOfStream && !_engine.IsInputPaused && _engine.Output.Length <= _outputLimit;
            }

            if (canRead)
            {
                read = ReadTransportAsync(buffer);
            }

            await (read is null ? signal : Task.WhenAny(read, signal)).ConfigureAwait(false);
            if (read is { IsCompleted: true })
            {
                int count = await read.ConfigureAwait(false);
                read = null;
                lock (Gate)
                {
                    if (_engine.Phase != SshEnginePhase.Closed)
                    {
                        if (count == 0)
                        {
                            endOfStream = true;
                            _engine.ReceiveEndOfStream(Now);
                        }
                        else
                        {
                            _engine.Receive(buffer.AsSpan(0, count), Now);
                        }

                        AfterEngineCall();
                    }
                }
            }
        }

        // The disconnect may have come from a command or the timer after the last drain.
        await DrainEventsAsync().ConfigureAwait(false);
        _ = read?.ContinueWith(static t => _ = t.Exception, TaskScheduler.Default);

        // A buffer goes back only when no read can still write into it: one that is pending or failed keeps it.
        if (read is null && _transportError is null)
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Reads once. A failing transport is the end of the stream; the error is kept for the report.</summary>
    private async Task<int> ReadTransportAsync(byte[] buffer)
    {
        try
        {
            return await _transport.ReadAsync(buffer.AsMemory(0, ReadBufferSize), _io.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            lock (Gate)
            {
                _transportError ??= ex;
            }

            return 0;
        }
    }

    private async Task DrainEventsAsync()
    {
        while (true)
        {
            SshEvent? sshEvent;
            lock (Gate)
            {
                if (!_engine.TryReadEvent(out sshEvent))
                {
                    // Input held back by an answered question, or one event at a time, continues here.
                    if (!_engine.IsInputPaused && _engine.Phase != SshEnginePhase.Closed)
                    {
                        _engine.Receive([], Now);
                        AfterEngineCall();
                    }

                    if (!_engine.TryReadEvent(out sshEvent))
                    {
                        // It may have taken up held input that raised no event and left something to send.
                        AfterEngineCall();
                        return;
                    }
                }

                bool consumed = Consume(sshEvent);
                AfterEngineCall();
                if (consumed)
                {
                    continue;
                }
            }

            await DispatchAsync(sshEvent).ConfigureAwait(false);
        }
    }

    /// <summary>The driver's own handling, under <see cref="Gate"/>. True when the handler does not need the event.</summary>
    private bool Consume(SshEvent sshEvent)
    {
        DriverChannel? channel;
        switch (sshEvent)
        {
            case ChannelDataReceived data when _channels.TryGetValue(data.Channel, out channel):
                channel.OnData(data.ExtendedDataType, data.Data.Span);
                return true;
            case ChannelWindowAvailable window when _channels.TryGetValue(window.Channel, out channel):
                channel.PulseWriter();
                return true;
            case ChannelEofReceived eof when _channels.TryGetValue(eof.Channel, out channel):
                channel.OnEof();
                return true;
            case ChannelTimedOut timedOut when _channels.TryGetValue(timedOut.Channel, out channel):
                channel.OnTimedOut(new SshChannelTimeoutException(timedOut.ChannelType, timedOut.Idle));
                return true;
            case ChannelClosed closed when _channels.Remove(closed.Channel, out channel):
                channel.OnClosed();
                return true;
            case ChannelOpened opened when _channels.TryGetValue(opened.Channel, out channel):
                channel.OnOpened();
                return false;
            case ChannelOpenFailed failed when _channels.Remove(failed.Channel, out channel):
                channel.OnOpenFailed(failed.Reason, failed.Description);
                return false;
            case KeyExchangeCompleted:
                PulseWriters();
                return false;
            case ConnectionClosed closed:
                _closedEventSeen = true;
                if (!_closedByUs)
                {
                    _fault ??= _transportError is { } error && closed.Error is SshDisconnectedException d
                        ? new SshDisconnectedException(SshDisconnectReason.ConnectionLost, error.Message, d.ByPeer, error)
                        : closed.Error;
                }

                return false;
            default:
                return false;
        }
    }

    private async Task DispatchAsync(SshEvent sshEvent)
    {
        CancellationToken closing = _closing.Token;
        try
        {
            ValueTask handling = _handler.HandleAsync(sshEvent, this, closing);
            if (handling.IsCompleted)
            {
                await handling.ConfigureAwait(false);
            }
            else
            {
                Task task = handling.AsTask();

                // A handler that ignores the token is abandoned; its late failure is of no interest.
                _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
                await task.WaitAsync(closing).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (closing.IsCancellationRequested)
        {
        }
        catch (SshDisconnectedException) when (closing.IsCancellationRequested)
        {
        }
    }

    private async Task WriteLoopAsync()
    {
        // Pooled like the reader's; it holds only what goes on the wire. A write that throws keeps it.
        byte[] buffer = ArrayPool<byte>.Shared.Rent(WriteChunkSize);
        try
        {
            while (true)
            {
                int count;
                Task signal;
                lock (Gate)
                {
                    if (_engineDisposed)
                    {
                        break;
                    }

                    count = Math.Min(_engine.Output.Length, WriteChunkSize);
                    _engine.Output.Span[..count].CopyTo(buffer);
                    if (count == 0 && _stopWriter)
                    {
                        break;
                    }

                    _writeSignal.Reset();
                    signal = _writeSignal.Task;
                }

                if (count == 0)
                {
                    await signal.WaitAsync(_io.Token).ConfigureAwait(false);
                    continue;
                }

                await _transport.WriteAsync(buffer.AsMemory(0, count), _io.Token).ConfigureAwait(false);
                await _transport.FlushAsync(_io.Token).ConfigureAwait(false);
                lock (Gate)
                {
                    // A write abandoned at teardown can finish after the engine is gone.
                    if (_engineDisposed)
                    {
                        break;
                    }

                    // Consumed only now, so the engine's buffer limit covers bytes still being written.
                    _engine.ConsumeOutput(count);
                    AfterEngineCall();
                    if (_engine.Output.Length <= SendHighWater / 2)
                    {
                        PulseWriters();
                    }

                    if (_engine.Output.Length <= _outputLimit)
                    {
                        _pumpSignal.Set();
                    }
                }
            }

            ArrayPool<byte>.Shared.Return(buffer);
        }
        catch (Exception ex) when (!_io.IsCancellationRequested)
        {
            await OnWriteFailedAsync(ex).ConfigureAwait(false);
        }
        catch (Exception) when (_io.IsCancellationRequested)
        {
        }
    }

    private async Task OnWriteFailedAsync(Exception error)
    {
        lock (Gate)
        {
            _transportError ??= error;
            if (_stopWriter)
            {
                return;
            }
        }

        // The peer may have said why before it closed; give the reader a moment to deliver that.
        await Task.Delay(TeardownTimeout / 2, _time, _closing.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        lock (Gate)
        {
            if (_engineDisposed || _engine.Phase == SshEnginePhase.Closed)
            {
                return;
            }

            _engine.ReceiveEndOfStream(Now);
            AfterEngineCall();
            _pumpSignal.Set();
        }

        await _closing.CancelAsync().ConfigureAwait(false);
    }

    private void PulseWriters()
    {
        foreach (DriverChannel channel in _channels.Values)
        {
            channel.PulseWriter();
        }
    }

    private void FailChannels(Exception? cause)
    {
        foreach (DriverChannel channel in _channels.Values)
        {
            channel.OnLost(Lost(cause));
        }

        _channels.Clear();
    }

    /// <summary>A level-triggered wake-up; all members are used under <see cref="Gate"/>.</summary>
    private sealed class Signal
    {
        private TaskCompletionSource _source = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Task => _source.Task;

        public void Set() => _source.TrySetResult();

        public void Reset()
        {
            if (_source.Task.IsCompleted)
            {
                _source = new(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }
    }
}
