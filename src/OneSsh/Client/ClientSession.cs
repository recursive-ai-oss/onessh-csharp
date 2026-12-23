using System.Linq;
using RecursiveAI.OneSsh.Client.Forwarding;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A session channel on the client side.</summary>
internal sealed class ClientSession : SshSession
{
    private readonly DriverChannel _channel;

    // Guarded by the channel's lock. Replies to channel requests come in the order the requests were sent (RFC 4254 §5.4).
    private readonly Queue<TaskCompletionSource<bool>> _replies = new();
    private readonly List<string> _refused = [];
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _agentForwarded;
    private X11Forwarding.Grant? _x11;
    private int? _status;
    private string? _signal;

    private ClientSession(SshChannelStreams streams)
    {
        _channel = streams.Channel;
        _channel.Owner = this;
        StandardInput = new ChannelStream(_channel, _channel.Data, canRead: false, canWrite: true, extendedDataType: null);
        StandardOutput = new ChannelStream(_channel, _channel.Data, canRead: true, canWrite: false, extendedDataType: null);
        StandardError = new ChannelStream(_channel, _channel.Error, canRead: true, canWrite: false, extendedDataType: null);
    }

    public override Stream StandardInput { get; }

    public override Stream StandardOutput { get; }

    public override Stream StandardError { get; }

    /// <summary>The channel, for tests that order what happens to it.</summary>
    internal DriverChannel Channel => _channel;

    public override IReadOnlyList<string> RefusedEnvironment => _refused;

    public override bool IsAgentForwarded => _agentForwarded;

    public override bool IsStandardErrorTruncated
    {
        get
        {
            lock (_channel.Gate)
            {
                return _channel.Error.IsTruncated;
            }
        }
    }

    /// <summary>Opens a session channel, asks for the environment and sends <paramref name="request"/>.</summary>
    public static async Task<ClientSession> StartAsync(
        SshDriver driver,
        ChannelRequest request,
        PtyRequest? terminal,
        IReadOnlyDictionary<string, string> environment,
        int? errorBufferLimit,
        int maxPendingRequests,
        CancellationToken cancellationToken,
        AgentForwarding? agent = null,
        (X11Forwarding Forwarding, SshX11Forwarding Display)? x11 = null)
    {
        ClientSession session = await driver.InvokeCoreAsync(
            engine =>
            {
                uint id = engine.OpenChannel(new SessionOpenData());

                // Attached before any reply can be processed.
                SshChannelStreams streams = driver.OpenStreams(id, errorBufferLimit);
                streams.Channel.AwaitOpen();
                return new ClientSession(streams);
            },
            cancellationToken).ConfigureAwait(false);

        bool asked = false;
        try
        {
            await session._channel.Opened.WaitAsync(cancellationToken).ConfigureAwait(false);

            if (terminal is not null
                && !await session.ReplyAsync(session.Request(terminal), terminal.RequestType, cancellationToken).ConfigureAwait(false))
            {
                throw new SshRequestRefusedException(terminal.RequestType);
            }

            // Refused, the session goes on without it, as ssh does.
            if (x11 is { } display)
            {
                // Granted before the request is sent: the server may open a channel as soon as it has answered.
                X11Forwarding.Grant grant = await display.Forwarding.GrantAsync(display.Display, cancellationToken).ConfigureAwait(false);
                session.Lend(grant);
                if (!await session.ReplyAsync(session.Request(grant.Request), grant.Request.RequestType, cancellationToken).ConfigureAwait(false))
                {
                    session.TakeBack();
                }
            }

            if (agent is not null)
            {
                var forward = new AuthAgentRequest();
                bool accepted = await session.ReplyAsync(session.Request(forward), forward.RequestType, cancellationToken).ConfigureAwait(false);
                agent.Accepted |= accepted;
                session._agentForwarded = agent.Accepted;
            }

            // Sent without waiting for each reply, within the limit on requests awaiting one.
            var pending = new Queue<(string Name, Task<bool> Reply)>();
            foreach ((string name, string value) in environment.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                while (pending.Count >= Math.Max(1, maxPendingRequests - 1))
                {
                    await session.TakeEnvironmentReplyAsync(pending, cancellationToken).ConfigureAwait(false);
                }

                pending.Enqueue((name, session.Request(new EnvRequest(name, value))));
            }

            // With a limit of one request the environment replies are all taken first.
            while (maxPendingRequests <= 1 && pending.Count > 0)
            {
                await session.TakeEnvironmentReplyAsync(pending, cancellationToken).ConfigureAwait(false);
            }

            Task<bool> started = session.Request(request);
            asked = true;
            while (pending.Count > 0)
            {
                await session.TakeEnvironmentReplyAsync(pending, cancellationToken).ConfigureAwait(false);
            }

            if (!await session.ReplyAsync(started, request.RequestType, cancellationToken).ConfigureAwait(false))
            {
                throw new SshRequestRefusedException(request.RequestType);
            }

            return session;
        }
        catch
        {
            // The program may be running already, though its reply was not waited for.
            if (asked && cancellationToken.IsCancellationRequested)
            {
                await TerminateAsync(session, TimeProvider.System).ConfigureAwait(false);
            }

            await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // RFC 4254 §6.9: asks for the program to be ended before the channel is closed, which by itself leaves it running. The
    // request has no reply, and a server may ignore it.
    internal static async Task TerminateAsync(SshSession session, TimeProvider time)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(1), time);
        try
        {
            await session.SignalAsync("TERM", limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is SshException or IOException or ObjectDisposedException or InvalidOperationException or OperationCanceledException)
        {
            // The cancellation is what the caller hears of.
        }
    }

    public override async Task<SshExit> WaitForExitAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed.Task.IsCompleted, this);
        await Task.WhenAny(_channel.Completion, _disposed.Task).WaitAsync(cancellationToken).ConfigureAwait(false);

        // Disposal wins over a close that arrived while this wait had not yet returned, so the outcome does not depend on which
        // continuation ran first. Disposal marks itself under the same lock.
        lock (_channel.Gate)
        {
            ObjectDisposedException.ThrowIf(_disposed.Task.IsCompleted, this);
            if (_channel.Completion.IsCompletedSuccessfully)
            {
                return new SshExit(_status, _signal);
            }
        }

        await _channel.Completion.ConfigureAwait(false);
        throw new InvalidOperationException("The channel did not end.");
    }

    public override Task SignalAsync(string signal, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(signal);
        return Notify(new SignalRequest(signal), cancellationToken);
    }

    public override Task ResizeAsync(int columns, int rows, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(columns);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(rows);
        return Notify(new WindowChangeRequest((uint)columns, (uint)rows, 0, 0), cancellationToken);
    }

    public override async Task BreakAsync(TimeSpan length = default, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(length, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length.TotalMilliseconds, uint.MaxValue, nameof(length));
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed.Task.IsCompleted, this);
        var request = new BreakRequest((uint)length.TotalMilliseconds);
        if (!await ReplyAsync(Request(request), request.RequestType, cancellationToken).ConfigureAwait(false))
        {
            throw new SshRequestRefusedException(request.RequestType);
        }
    }

    public override bool IsX11Forwarded => _x11 is not null;

    // What a session lent ends with its channel.
    private void Lend(X11Forwarding.Grant grant)
    {
        _x11 = grant;
        _ = _channel.Completion.ContinueWith(
            static (done, state) =>
            {
                _ = done.Exception;
                ((X11Forwarding.Grant)state!).Dispose();
            },
            grant, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }

    private void TakeBack()
    {
        _x11?.Dispose();
        _x11 = null;
    }

    public override ValueTask DisposeAsync()
    {
        _x11?.Dispose();
        lock (_channel.Gate)
        {
            if (_disposed.TrySetResult())
            {
                _channel.Close();
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <summary>A request from the server about this session; true when it is one a client takes.</summary>
    internal bool OnRequest(ChannelRequest request)
    {
        lock (_channel.Gate)
        {
            switch (request)
            {
                case ExitStatusRequest exit:
                    _status = unchecked((int)exit.Status);
                    return true;
                case ExitSignalRequest signal:
                    _signal = signal.Signal;
                    return true;
                default:
                    return false;
            }
        }
    }

    internal void OnReply(bool success)
    {
        lock (_channel.Gate)
        {
            if (_replies.TryDequeue(out TaskCompletionSource<bool>? reply))
            {
                reply.TrySetResult(success);
            }
        }
    }

    /// <summary>Sends a request that wants no reply. A session that already ended ignores it; a lost connection throws.</summary>
    private Task Notify(ChannelRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed.Task.IsCompleted, this);
        return !_channel.TrySendRequest(request, wantReply: false) && _channel.Completion.IsFaulted ? _channel.Completion : Task.CompletedTask;
    }

    private Task<bool> Request(ChannelRequest request)
    {
        lock (_channel.Gate)
        {
            var reply = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _replies.Enqueue(reply);
            if (!_channel.TrySendRequest(request, wantReply: true))
            {
                // The channel is gone; ReplyAsync finds out why.
                reply.TrySetCanceled();
            }

            return reply.Task;
        }
    }

    /// <summary>The server's answer; a channel closed without one is a refusal, a lost connection throws.</summary>
    private async Task<bool> ReplyAsync(Task<bool> reply, string requestType, CancellationToken cancellationToken)
    {
        await Task.WhenAny(reply, _channel.Completion).WaitAsync(cancellationToken).ConfigureAwait(false);
        if (reply.IsCompletedSuccessfully)
        {
            return await reply.ConfigureAwait(false);
        }

        await _channel.Completion.WaitAsync(cancellationToken).ConfigureAwait(false);
        throw new SshRequestRefusedException(requestType);
    }

    private async Task TakeEnvironmentReplyAsync(Queue<(string Name, Task<bool> Reply)> pending, CancellationToken cancellationToken)
    {
        (string name, Task<bool> reply) = pending.Dequeue();
        if (!await ReplyAsync(reply, "env", cancellationToken).ConfigureAwait(false))
        {
            _refused.Add(name);
        }
    }
}
