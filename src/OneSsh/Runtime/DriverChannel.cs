using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>The byte streams of one channel. Reads grant window back to the peer; writes wait for the peer's window. Disposing
/// <see cref="Data"/> or <see cref="Error"/> sends end of file; reading stays possible.</summary>
internal sealed class SshChannelStreams
{
    public SshChannelStreams(DriverChannel channel)
    {
        Channel = channel;
        Data = new ChannelStream(channel, channel.Data, canRead: true, canWrite: true, extendedDataType: null);
        Error = new ChannelStream(channel, channel.Error, canRead: true, canWrite: true, extendedDataType: 1);
    }

    public DriverChannel Channel { get; }

    public Stream Data { get; }

    /// <summary>Extended data type 1, standard error.</summary>
    public Stream Error { get; }

    /// <summary>Completes when the channel is closed in both directions; faults when the connection is lost first.</summary>
    public Task Completion => Channel.Completion;
}

/// <summary>One channel as the driver holds it. Every member takes the driver's lock or says it is called under it.</summary>
internal sealed class DriverChannel
{
    // The most offered to the engine in one call, so that the lock is not held for a long encryption.
    private const int SendSlice = 64 * 1024;

    private readonly SshDriver _driver;
    private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TaskCompletionSource? _writable;
    private bool _released;
    private bool _closeRequested;
    private bool _awaitingOpen;
    private bool _eofSent;

    public DriverChannel(SshDriver driver, uint id, int? errorBufferLimit)
    {
        _driver = driver;
        Id = id;
        Data = new InboundQueue(this, limit: null);
        Error = new InboundQueue(this, errorBufferLimit);

        // Nobody has to await these.
        Observe(_opened.Task);
        Observe(_completion.Task);
    }

    public uint Id { get; }

    public InboundQueue Data { get; }

    public InboundQueue Error { get; }

    /// <summary>Whatever the client or server keeps with the channel.</summary>
    public object? Owner { get; set; }

    public Lock Gate => _driver.Gate;

    /// <summary>The type of the channel, for the exception of a refused open.</summary>
    public string ChannelType { get; set; } = "session";

    /// <summary>Completes on the peer's confirmation of a channel opened here; faults on refusal or a lost connection.</summary>
    public Task Opened => _opened.Task;

    public Task Completion => _completion.Task;

    /// <summary>Says the channel was just opened from here: it cannot be closed before the peer confirms it. Called under the
    /// same lock as the open. A channel accepted from the peer is open from the start.</summary>
    public void AwaitOpen() => _awaitingOpen = true;

    /// <summary>Sends all of <paramref name="data"/>, waiting for the window and the output buffer.</summary>
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, uint? extendedDataType, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Task wait;
            lock (Gate)
            {
                if (_completion.Task.IsFaulted)
                {
                    wait = _completion.Task;
                }
                else if (_released || _closeRequested)
                {
                    throw new IOException("The SSH channel is closed.");
                }
                else if (_eofSent)
                {
                    throw new InvalidOperationException("End of file was already sent on this channel.");
                }
                else if (_driver.Engine.Phase == SshEnginePhase.Closed)
                {
                    wait = _completion.Task;
                }
                else if (data.IsEmpty)
                {
                    return;
                }
                else if (_driver.IsOutputBackedUp)
                {
                    wait = (_writable ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
                }
                else
                {
                    _driver.TellTime();
                    int sent = 0;
                    if (!TrySend(data.Span[..Math.Min(data.Length, SendSlice)], extendedDataType, out sent))
                    {
                        if (_awaitingOpen || _driver.Engine.Phase == SshEnginePhase.Closed)
                        {
                            throw new IOException("The SSH channel is closed.");
                        }

                        // The engine has the peer's close and its event has not been read yet. The write fails once it has, so
                        // that whoever sees the failure also sees <see cref="Completion"/> say why.
                        wait = _completion.Task;
                    }
                    else if (sent > 0)
                    {
                        data = data[sent..];
                        if (data.IsEmpty)
                        {
                            return;
                        }

                        continue;
                    }
                    else
                    {
                        wait = (_writable ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
                    }
                }
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Sends end of file once; does nothing on a channel that is gone.</summary>
    public void SendEof()
    {
        lock (Gate)
        {
            if (!_eofSent && !_released && !_closeRequested)
            {
                _eofSent = true;
                TryCommand(engine => engine.SendEof(Id));
            }
        }
    }

    /// <summary>Sends a request; false when the channel or connection no longer takes one.</summary>
    public bool TrySendRequest(ChannelRequest request, bool wantReply)
    {
        lock (Gate)
        {
            return !_released && !_closeRequested && TryCommand(engine => engine.SendChannelRequest(Id, request, wantReply));
        }
    }

    /// <summary>Closes the channel and discards unread data. A channel not yet confirmed closes once it is.</summary>
    public void Close()
    {
        lock (Gate)
        {
            if (_released || _closeRequested)
            {
                Data.Discard();
                Error.Discard();
                return;
            }

            // Credit what is being discarded before the close goes out.
            Data.Discard();
            Error.Discard();
            _closeRequested = true;
            if (!_awaitingOpen)
            {
                TryCommand(engine => engine.CloseChannel(Id));
            }

            PulseWriter();
        }
    }

    /// <summary>Returns window for handled bytes. Called under <see cref="Gate"/>. Also after the peer closed the channel: the
    /// engine counts unread bytes against the connection until they are consumed.</summary>
    public void Credit(int count)
    {
        // No delegate here or in TrySend: both run for every packet, and a closure would allocate each time.
        if (count <= 0 || _closeRequested || _driver.Engine.Phase == SshEnginePhase.Closed)
        {
            return;
        }

        try
        {
            _driver.Engine.ConsumeData(Id, count);
        }
        catch (InvalidOperationException)
        {
            // As in TryCommand.
            return;
        }

        _driver.AfterEngineCall();
    }

    private bool TrySend(ReadOnlySpan<byte> data, uint? extendedDataType, out int sent)
    {
        sent = 0;
        if (_driver.Engine.Phase == SshEnginePhase.Closed)
        {
            return false;
        }

        try
        {
            sent = _driver.Engine.SendData(Id, data, extendedDataType);
        }
        catch (InvalidOperationException)
        {
            // As in TryCommand.
            return false;
        }

        _driver.AfterEngineCall();
        return true;
    }

    // The methods below are called by the driver under Gate.
    public void OnData(uint? extendedDataType, ReadOnlySpan<byte> data)
    {
        switch (extendedDataType)
        {
            case null:
                Data.Append(data);
                break;
            case 1:
                Error.Append(data);
                break;
            default:
                Credit(data.Length);
                break;
        }
    }

    public void OnOpened()
    {
        _awaitingOpen = false;
        _opened.TrySetResult();
        if (_closeRequested)
        {
            TryCommand(engine => engine.CloseChannel(Id));
        }
    }

    public void OnOpenFailed(SshChannelOpenFailureReason reason, string description)
    {
        _released = true;
        var error = new SshChannelOpenException(ChannelType, reason, description);
        Data.Fail(error);
        Error.Fail(error);
        _opened.TrySetException(error);
        _completion.TrySetException(error);
        PulseWriter();
    }

    public void OnEof()
    {
        Data.End();
        Error.End();
    }

    public void OnClosed()
    {
        _released = true;
        Data.End();
        Error.End();
        _opened.TrySetResult();
        _completion.TrySetResult();
        PulseWriter();
    }

    /// <summary>The engine closed the channel for carrying nothing: reads and writes say so.</summary>
    public void OnTimedOut(SshChannelTimeoutException error)
    {
        _closeRequested = true;
        Data.Fail(error);
        Error.Fail(error);
        _opened.TrySetResult();
        _completion.TrySetException(error);
        PulseWriter();
    }

    public void OnLost(SshDisconnectedException error)
    {
        _released = true;
        Data.Fail(error);
        Error.Fail(error);
        _opened.TrySetException(error);
        _completion.TrySetException(error);
        PulseWriter();
    }

    public void PulseWriter()
    {
        _writable?.TrySetResult();
        _writable = null;
    }

    private static void Observe(Task task) =>
        _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);

    private bool TryCommand(Action<IProtocolEngine> command)
    {
        if (_driver.Engine.Phase == SshEnginePhase.Closed)
        {
            return false;
        }

        try
        {
            command(_driver.Engine);
        }
        catch (InvalidOperationException)
        {
            // The peer's close can free the channel in the engine before its event is read here.
            return false;
        }

        _driver.AfterEngineCall();
        return true;
    }
}
