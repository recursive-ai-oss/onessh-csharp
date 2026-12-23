using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>The life of a forward: it runs until it is disposed, its listener fails or its SSH connection ends.</summary>
internal abstract class Forward : SshForward
{
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly HashSet<Task> _connections = [];

    // Never disposed: it owns no timer, and connections may look at it after the forward is gone.
    private readonly CancellationTokenSource _stopping = new();
    private IAsyncDisposable? _owned;
    private bool _stopped;

    protected Forward(int maxConnections)
    {
        MaxConnections = maxConnections;
        _ = _completion.Task.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
    }

    public override Task Completion => _completion.Task;

    public override int BoundPort => BoundEndPoint switch
    {
        IPEndPoint ip => ip.Port,
        DnsEndPoint dns => dns.Port,
        _ => 0,
    };

    public override IReadOnlyList<SshForwardingFailure> FailedForwardings =>
        _owned is SshConnection connection ? connection.FailedForwardings : [];

    protected int MaxConnections { get; }

    protected CancellationToken Stopping => _stopping.Token;

    /// <summary>Makes the forward's disposal close <paramref name="owned"/> too.</summary>
    public SshForward Owning(IAsyncDisposable owned)
    {
        _owned = owned;
        return this;
    }

    /// <summary>Stops the forward when the connection does: with its error when it was lost.</summary>
    public void Follow(Task run) => _ = run.ContinueWith(
        t => Stop(t.Exception?.InnerException), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);

    /// <summary>Stops listening and resets every connection. Does not wait.</summary>
    public void Stop(Exception? cause)
    {
        lock (_connections)
        {
            if (_stopped)
            {
                return;
            }

            _stopped = true;
        }

        _stopping.Cancel();
        OnStopped();
        if (cause is null)
        {
            _completion.TrySetResult();
        }
        else
        {
            _completion.TrySetException(cause);
        }
    }

    public override async ValueTask DisposeAsync()
    {
        Stop(null);
        await ReleaseAsync().ConfigureAwait(false);
        Task[] connections;
        lock (_connections)
        {
            connections = [.. _connections];
        }

        await Task.WhenAll(connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (_owned is { } owned)
        {
            await owned.DisposeAsync().ConfigureAwait(false);
        }
    }

    protected abstract void OnStopped();

    /// <summary>What disposal has to wait for besides the connections.</summary>
    protected virtual ValueTask ReleaseAsync() => default;

    /// <summary>Runs one connection, counted against <see cref="MaxConnections"/>. False when the forward has stopped or is
    /// full, and then <paramref name="serve"/> is not called.</summary>
    protected bool TryServe(Func<CancellationToken, Task> serve, Action? done = null)
    {
        lock (_connections)
        {
            if (_stopped || _connections.Count >= MaxConnections)
            {
                return false;
            }

            // On the pool, so that nothing of it runs under the caller's locks or in the connection's event loop.
            Task task = Task.Run(() => serve(_stopping.Token), CancellationToken.None);
            _connections.Add(task);
            _ = task.ContinueWith(
                t =>
                {
                    _ = t.Exception;
                    lock (_connections)
                    {
                        _connections.Remove(t);
                    }

                    done?.Invoke();
                },
                CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            return true;
        }
    }
}
