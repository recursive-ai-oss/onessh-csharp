using System.Linq;
using System.Buffers.Binary;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// Global requests (RFC 4254 §4, §7.1; PROTOCOL §2.2, §2.4, §2.5).
internal sealed partial class ConnectionLayer
{
    private sealed class InboundGlobal(GlobalRequest request)
    {
        public GlobalRequest Request { get; } = request;

        public bool? Success { get; set; }

        public byte[] ResponseData { get; set; } = [];
    }

    private readonly Queue<InboundGlobal> _inboundGlobal = new();

    /// <summary>Global requests we sent that await a reply; the flag marks the engine's own keepalives.</summary>
    private readonly Queue<(GlobalRequest Request, bool KeepAlive)> _outboundGlobal = new();

    // Server: what it listens on for the client.
    private readonly HashSet<(string Address, uint Port)> _listening = [];
    private readonly HashSet<string> _listeningPaths = new(StringComparer.Ordinal);

    // Client: what it asked the server to listen on and got.
    private readonly HashSet<(string Address, uint Port)> _forwarded = [];
    private readonly HashSet<string> _forwardedPaths = new(StringComparer.Ordinal);

    private int _keepAlives;

    // Requests we sent asking for no reply, less the failures that have come back for them all the same.
    private int _unasked;
    private bool _noMoreSessions;
    private bool _noMoreSessionsSent;

    public void SendGlobalRequest(GlobalRequest request, bool wantReply)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (wantReply && _outboundGlobal.Count - _keepAlives >= Limits.MaxPendingRequests)
        {
            throw new InvalidOperationException(
                $"{Limits.MaxPendingRequests} global requests already await a reply (SshLimits.MaxPendingRequests).");
        }

        if (request is TcpipForwardRequest { Port: 0 } && !wantReply)
        {
            throw new ArgumentException("A forward on port 0 needs a reply, which carries the port chosen.", nameof(wantReply));
        }

        Host.Send(new GlobalRequestMessage(wantReply, request));
        if (wantReply)
        {
            _outboundGlobal.Enqueue((request, false));
        }
        else
        {
            _unasked++;
            Record(request, default);
        }

        _noMoreSessionsSent |= request is NoMoreSessionsRequest;
    }

    /// <summary>Sends <c>keepalive@openssh.com</c> for the transport. Its reply is swallowed here.</summary>
    public void SendKeepAlive()
    {
        if (!_authenticated || _failed || _keepAlives >= Limits.MaxPendingRequests)
        {
            return;
        }

        var request = new KeepAliveRequest();
        Host.Send(new GlobalRequestMessage(true, request));
        _outboundGlobal.Enqueue((request, true));
        _keepAlives++;
    }

    public void ReplyToGlobalRequest(bool success, ReadOnlySpan<byte> responseData)
    {
        InboundGlobal pending = _inboundGlobal.FirstOrDefault(static r => r.Success is null)
            ?? throw new InvalidOperationException("No global request awaits a reply.");
        if (success && pending.Request is TcpipForwardRequest { Port: 0 } && !IsPort(responseData))
        {
            throw new ArgumentException("The reply to a forward on port 0 is the port chosen, as a uint32.", nameof(responseData));
        }

        pending.Success = success;
        pending.ResponseData = success ? responseData.ToArray() : [];
        if (success && IsServer)
        {
            Listen(pending.Request, pending.ResponseData);
        }

        FlushGlobalReplies();
    }

    private static bool IsPort(ReadOnlySpan<byte> data) =>
        data.Length == 4 && BinaryPrimitives.ReadUInt32BigEndian(data) is > 0 and <= 65535;

    private void Listen(GlobalRequest request, ReadOnlySpan<byte> responseData)
    {
        switch (request)
        {
            case TcpipForwardRequest forward:
                _listening.Add((forward.Address, forward.Port != 0 ? forward.Port : BinaryPrimitives.ReadUInt32BigEndian(responseData)));
                break;
            case CancelTcpipForwardRequest cancel:
                _listening.Remove((cancel.Address, cancel.Port));
                break;
            case StreamLocalForwardRequest forward:
                _listeningPaths.Add(forward.SocketPath);
                break;
            case CancelStreamLocalForwardRequest cancel:
                _listeningPaths.Remove(cancel.SocketPath);
                break;
        }
    }

    private void Record(GlobalRequest request, ReadOnlySpan<byte> responseData)
    {
        switch (request)
        {
            case TcpipForwardRequest forward:
                _forwarded.Add((forward.Address, forward.Port != 0 ? forward.Port : BinaryPrimitives.ReadUInt32BigEndian(responseData)));
                break;
            case CancelTcpipForwardRequest cancel:
                _forwarded.Remove((cancel.Address, cancel.Port));
                break;
            case StreamLocalForwardRequest forward:
                _forwardedPaths.Add(forward.SocketPath);
                break;
            case CancelStreamLocalForwardRequest cancel:
                _forwardedPaths.Remove(cancel.SocketPath);
                break;
        }
    }

    // RFC 4254 §7.2 matches on the port number. A request still unanswered counts: the server may open before we read its reply.
    private bool HasRemoteForward(uint port) =>
        _forwarded.Any(f => f.Port == port)
        || _outboundGlobal.Any(o => o.Request is TcpipForwardRequest forward && forward.Port == port && port != 0);

    private bool HasRemoteStreamForward(string path) =>
        _forwardedPaths.Contains(path)
        || _outboundGlobal.Any(o => o.Request is StreamLocalForwardRequest forward && forward.SocketPath == path);

    private void OnGlobalReply(bool success, ReadOnlyMemory<byte> responseData)
    {
        if (!_outboundGlobal.TryDequeue(out (GlobalRequest Request, bool KeepAlive) sent))
        {
            // Dropbear 2019.78's dbclient answers hostkeys-00@openssh.com with a failure although no reply was asked for
            // (observed), and sshd lets it pass. One failure is let pass for each such request we sent.
            if (!success && _unasked > 0)
            {
                _unasked--;
                return;
            }

            throw Violation("a global reply arrived with no request awaiting one");
        }

        if (sent.KeepAlive)
        {
            _keepAlives--;
            return;
        }

        if (success)
        {
            if (sent.Request is TcpipForwardRequest { Port: 0 } && !IsPort(responseData.Span))
            {
                throw Violation("the reply to a forward on port 0 does not carry a port");
            }

            Record(sent.Request, responseData.Span);
        }

        Host.Raise(new GlobalReplyReceived(success, responseData));
    }

    private void OnGlobalRequest(GlobalRequestMessage message)
    {
        GlobalRequest request = message.Request;
        bool wantReply = message.WantReply;
        if (wantReply && _inboundGlobal.Count >= Limits.MaxPendingRequests)
        {
            Fail("too many global requests await a reply");
            return;
        }

        if (IsServer && request is NoMoreSessionsRequest)
        {
            _noMoreSessions = true;
            Decide(request, wantReply, true);
            return;
        }

        if (!(IsServer ? Admit(request, wantReply) : request is HostKeysRequest))
        {
            // A keepalive is answered with a failure like any request not served; either answer shows we are alive.
            if (request is not KeepAliveRequest)
            {
                Refused(request.RequestName, null, request switch
                {
                    TcpipForwardRequest forward => $"{forward.Address}:{forward.Port}",
                    StreamLocalForwardRequest forward => forward.SocketPath,
                    _ => null,
                });
            }

            Decide(request, wantReply, false);
            return;
        }

        if (wantReply)
        {
            _inboundGlobal.Enqueue(new InboundGlobal(request));
        }
        else if (IsServer)
        {
            Listen(request, default);
        }

        Host.Raise(new GlobalRequestReceived(request, wantReply));
    }

    private void Decide(GlobalRequest request, bool wantReply, bool success)
    {
        if (wantReply)
        {
            _inboundGlobal.Enqueue(new InboundGlobal(request) { Success = success });
            FlushGlobalReplies();
        }
    }

    private bool Admit(GlobalRequest request, bool wantReply) => request switch
    {
        TcpipForwardRequest forward => (forward.Port != 0 || wantReply) && RoomToListen()
            && PolicyRules.AllowsHost(Policy.RemoteForwarding, forward.Address, forward.Port),
        CancelTcpipForwardRequest cancel => _listening.Contains((cancel.Address, cancel.Port))
            || _inboundGlobal.Any(r => r.Request is TcpipForwardRequest f && f.Address == cancel.Address && f.Port == cancel.Port && r.Success != false),
        StreamLocalForwardRequest forward => RoomToListen() && PolicyRules.AllowsPath(Policy.RemoteStreamForwarding, forward.SocketPath),
        CancelStreamLocalForwardRequest cancel => _listeningPaths.Contains(cancel.SocketPath)
            || _inboundGlobal.Any(r => r.Request is StreamLocalForwardRequest f && f.SocketPath == cancel.SocketPath && r.Success != false),
        // The application signs or refuses; it asks only for keys the server announced.
        HostKeysProveRequest => wantReply,
        _ => false,
    };

    private bool RoomToListen()
    {
        int pending = _inboundGlobal.Count(static r => r.Success is null && r.Request is TcpipForwardRequest or StreamLocalForwardRequest);
        return _listening.Count + _listeningPaths.Count + pending < Limits.MaxChannels;
    }

    private void FlushGlobalReplies()
    {
        while (_inboundGlobal.TryPeek(out InboundGlobal? head) && head.Success is bool success)
        {
            _inboundGlobal.Dequeue();
            Answer(success ? new RequestSuccessMessage(head.ResponseData) : new RequestFailureMessage());
        }
    }
}
