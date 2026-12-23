using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client.Forwarding;

internal readonly record struct GlobalReply(bool Success, ReadOnlyMemory<byte> Data);

/// <summary>
/// What one connection has asked the server for: the global requests awaiting a reply, which come in request order (RFC 4254
/// section 4), and the remote forwards, which decide the channels the server may open. Every global request that wants a reply goes
/// through <see cref="SendAsync"/>.
/// </summary>
internal sealed class RemoteForwards
{
    // Both guarded by the driver's lock, or by this one where no driver is at hand.
    private readonly Queue<(TaskCompletionSource<GlobalReply> Reply, Action<GlobalReply>? Received)> _pending = new();
    private readonly List<RemoteForward> _forwards = [];
    private readonly Lock _gate = new();

    /// <summary>Sends a request that wants a reply. The outer task completes when it is queued; the inner one with the reply, and
    /// never when the connection ends first. <paramref name="received"/> runs in the event loop as the reply arrives.</summary>
    public async ValueTask<Task<GlobalReply>> SendAsync(
        SshDriver driver, GlobalRequest request, Action<GlobalReply>? received, CancellationToken cancellationToken) =>
        await driver.InvokeCoreAsync(
            engine =>
            {
                var reply = new TaskCompletionSource<GlobalReply>(TaskCreationOptions.RunContinuationsAsynchronously);
                engine.SendGlobalRequest(request);
                lock (_gate)
                {
                    _pending.Enqueue((reply, received));
                }

                return reply.Task;
            },
            cancellationToken).ConfigureAwait(false);

    /// <summary>Waits for a reply, the end of the connection or the caller.</summary>
    public static async Task<GlobalReply> WaitAsync(Task<GlobalReply> reply, Task run, CancellationToken cancellationToken)
    {
        await Task.WhenAny(reply, run).WaitAsync(cancellationToken).ConfigureAwait(false);
        if (!reply.IsCompleted)
        {
            await run.ConfigureAwait(false);
            throw new SshDisconnectedException(SshDisconnectReason.ByApplication, "the connection was closed", byPeer: false);
        }

        return await reply.ConfigureAwait(false);
    }

    public void OnReply(bool success, ReadOnlyMemory<byte> data)
    {
        (TaskCompletionSource<GlobalReply> Reply, Action<GlobalReply>? Received) pending;
        lock (_gate)
        {
            if (!_pending.TryDequeue(out pending))
            {
                return;
            }
        }

        var reply = new GlobalReply(success, data.ToArray());
        pending.Received?.Invoke(reply);
        pending.Reply.TrySetResult(reply);
    }

    public void Add(RemoteForward forward)
    {
        lock (_gate)
        {
            if (forward.IsUnix || forward.Port != 0)
            {
                if (_forwards.Exists(f => f.IsUnix == forward.IsUnix && f.Listen == forward.Listen && f.Port == forward.Port))
                {
                    throw new InvalidOperationException("The connection forwards that address of the server already.");
                }
            }

            _forwards.Add(forward);
        }
    }

    public void Remove(RemoteForward forward)
    {
        lock (_gate)
        {
            _forwards.Remove(forward);
        }
    }

    public bool HasPort(string listen, uint port)
    {
        lock (_gate)
        {
            return _forwards.Exists(f => !f.IsUnix && f.Listen == listen && f.Port == port);
        }
    }

    /// <summary>The forward a channel the server opens belongs to, or null: then it is refused.</summary>
    public RemoteForward? Match(ChannelOpenData data)
    {
        lock (_gate)
        {
            switch (data)
            {
                case ForwardedTcpipOpenData tcp when tcp.Port != 0:
                    // The port decides (RFC 4254 section 7.2); the address only between two forwards of one port, since servers
                    // differ in how they write it.
                    List<RemoteForward> candidates = _forwards.FindAll(f => !f.IsUnix && f.Port == tcp.Port);
                    return candidates.Find(f => f.Listen == tcp.Address) ?? (candidates.Count == 1 ? candidates[0] : null);
                case ForwardedStreamLocalOpenData local:
                    return _forwards.Find(f => f.IsUnix && f.Listen == local.SocketPath);
                default:
                    return null;
            }
        }
    }
}
