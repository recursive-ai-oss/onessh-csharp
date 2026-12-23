using System.Linq;

namespace RecursiveAI.OneSsh.Server;

/// <summary>
/// The disposable <see cref="SshPrincipal.State"/> objects one connection's authenticator has returned. Each is disposed once: those
/// not in use when the client has authenticated, the rest when <see cref="CloseAsync"/> is called, and one that turns up after that
/// at once. Disposal runs on its own task, so one that blocks or throws holds up nothing else.
/// </summary>
internal sealed class PrincipalStates
{
    private readonly Lock _lock = new();
    private readonly HashSet<object> _seen = new(ReferenceEqualityComparer.Instance);
    private readonly List<object> _held = [];
    private readonly List<Task> _disposals = [];
    private bool _closed;

    public void Add(object? state)
    {
        if (state is not (IDisposable or IAsyncDisposable))
        {
            return;
        }

        lock (_lock)
        {
            // The same object again (a key query, then the signed request) is still one object.
            if (!_seen.Add(state))
            {
                return;
            }

            if (_closed)
            {
                _disposals.Add(DisposeOneAsync(state));
            }
            else
            {
                _held.Add(state);
            }
        }
    }

    public void ReleaseAllBut(object? inUse)
    {
        lock (_lock)
        {
            _disposals.AddRange(_held.Where(state => !ReferenceEquals(state, inUse)).Select(DisposeOneAsync));
            _held.RemoveAll(state => !ReferenceEquals(state, inUse));
        }
    }

    /// <summary>Disposes what is left and completes when every disposal started so far has.</summary>
    public Task CloseAsync()
    {
        lock (_lock)
        {
            _closed = true;
            ReleaseAllBut(null);
            return Task.WhenAll(_disposals);
        }
    }

    private static Task DisposeOneAsync(object state) => Task.Run(async () =>
    {
        try
        {
            if (state is IAsyncDisposable asynchronous)
            {
                await asynchronous.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                ((IDisposable)state).Dispose();
            }
        }
        catch (Exception)
        {
            // The application's own failure. Neither it nor the object is recorded.
        }
    });
}
