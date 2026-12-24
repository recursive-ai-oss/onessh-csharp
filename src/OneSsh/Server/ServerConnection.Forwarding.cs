using System.Buffers.Binary;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Connection;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

// Forwarding (RFC 4254 §7; OpenSSH PROTOCOL §2.4 for Unix sockets). The protocol core has already refused what the policy does not
// grant, by the name as sent; what is left here is what a name turns into, how much one client may hold, and ending it all.
internal sealed partial class ServerConnection
{
    // What a client is told when a destination cannot be had, whatever the reason: it learns nothing about the network from it.
    private const string ConnectFailed = "connect failed";

    // Guarded by _lock.
    private readonly Dictionary<ListenKey, Listener> _listeners = [];

    // Forwarded connections that hold or are about to hold a socket, those still draining after their channel closed included, so a
    // client cannot gather sockets by closing channels. Bounded at twice the channel limit: open channels are held to the limit
    // itself, and the rest is room for those closing, whose sockets go a moment after their channel, when a new one may already
    // be asked for. Guarded by _lock.
    private int _relays;

    private const string TooManyRelays = "too many forwarded connections are open or still closing";

    // Ends every forwarded connection and pending connect. Never disposed: it holds no timer and tasks may still use its token.
    private CancellationTokenSource ForwardStop { get; } = new();

    private TimeSpan ForwardConnectWait => Protocol.TimeLimit.ForTimer(_state.Settings.ServerLimits.ForwardConnectTimeout);

    // The core refuses what is not granted before it gets here; asking again costs nothing and keeps a slip there from opening a
    // socket.
    private static bool GrantsOpen(ChannelOpenData data, SshSessionPolicy policy) => data switch
    {
        DirectTcpipOpenData tcp => PolicyRules.AllowsHost(policy.LocalForwarding, tcp.Address, tcp.Port),
        DirectStreamLocalOpenData local => PolicyRules.AllowsPath(policy.LocalStreamForwarding, local.SocketPath),
        _ => true,
    };

    private static bool GrantsListen(ListenKey key, SshSessionPolicy policy) => key.Path
        ? PolicyRules.AllowsPath(policy.RemoteStreamForwarding, key.Address)
        : PolicyRules.AllowsHost(policy.RemoteForwarding, key.Address, key.Port);

    private void OpenDirect(ChannelOpenRequested open, SshDriver driver)
    {
        uint channel = open.Channel;
        ChannelOpenData data = open.Data;
        SshSessionPolicy policy = _policy!;
        SshPrincipal principal = _principal!;
        lock (_lock)
        {
            if (!_closed)
            {
                RelaySlot? slot = TakeRelaySlot();
                Track(Task.Run(() => slot is null
                    ? RefuseForRoomAsync(channel, data, driver)
                    : RunDirectAsync(channel, data, policy, principal, driver, slot)));
            }
        }
    }

    // Called under _lock. Null at the limit.
    private RelaySlot? TakeRelaySlot()
    {
        if (_relays >= 2L * _state.Settings.Limits.MaxChannels)
        {
            return null;
        }

        _relays++;
        return new RelaySlot(this);
    }

    private async Task RefuseForRoomAsync(uint channel, ChannelOpenData data, SshDriver driver)
    {
        Refuse("channel " + data.ChannelType, TooManyRelays);
        await ChannelCommandAsync(
            driver, engine => engine.RejectChannel(channel, SshChannelOpenFailureReason.ResourceShortage, TooManyRelays), CancellationToken.None)
            .ConfigureAwait(false);
    }

    private async Task RunDirectAsync(
        uint channel, ChannelOpenData data, SshSessionPolicy policy, SshPrincipal principal, SshDriver driver, RelaySlot slot)
    {
        using RelaySlot held = slot;
        string target = data is DirectTcpipOpenData tcp ? Name(tcp.Address, tcp.Port) : ((DirectStreamLocalOpenData)data).SocketPath;
        Socket? socket = null;
        string failure = "";
        try
        {
            using var timeout = new CancellationTokenSource(ForwardConnectWait, _state.Time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ForwardStop.Token, timeout.Token);
            (socket, failure) = data is DirectTcpipOpenData direct
                ? await ConnectTcpAsync(direct, policy, linked.Token).ConfigureAwait(false)
                : await ConnectPathAsync(((DirectStreamLocalOpenData)data).SocketPath, linked.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            failure = e is OperationCanceledException ? "the connection attempt timed out" : "the destination failed: " + e.GetType().Name;
        }

        if (ForwardStop.IsCancellationRequested)
        {
            socket?.Dispose();
            return;
        }

        if (socket is null)
        {
            Refuse("channel " + data.ChannelType, failure, target);
            await ChannelCommandAsync(
                driver, engine => engine.RejectChannel(channel, SshChannelOpenFailureReason.ConnectFailed, ConnectFailed), CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        // Accepted and given its streams in one step, so that no data is processed before there is somewhere to put it.
        SshChannelStreams? streams = null;
        await ChannelCommandAsync(
            driver,
            engine =>
            {
                engine.AcceptChannel(channel);
                streams = driver.OpenStreams(channel);
            },
            CancellationToken.None).ConfigureAwait(false);
        if (streams is null)
        {
            SocketAbort.Abort(socket);
            return;
        }

        string? address = (socket.RemoteEndPoint as IPEndPoint)?.ToString();
        await RelayAsync(socket, streams, held, principal, data.ChannelType, target, address, originator: null).ConfigureAwait(false);
    }

    private async Task RelayAsync(
        Socket socket, SshChannelStreams streams, RelaySlot slot, SshPrincipal principal, string type, string target, string? address,
        string? originator, CancellationToken? stop = null)
    {
        AuditForward(principal, type, target, address, originator, closed: false);
        try
        {
            await ForwardRelay.RunAsync(socket, streams, slot.Dispose, stop ?? ForwardStop.Token, _state.Time).ConfigureAwait(false);
        }
        finally
        {
            AuditForward(principal, type, target, address, originator, closed: true);
        }
    }

    private async Task<(Socket?, string)> ConnectTcpAsync(DirectTcpipOpenData target, SshSessionPolicy policy, CancellationToken cancellationToken)
    {
        // An empty name resolves to this host's own addresses.
        if (target.Port is 0 or > 65535 || target.Address.Length == 0)
        {
            return (null, "the destination is not a host and port");
        }

        IPAddress[] resolved = await _state.Resolve(target.Address, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlySet<IPAddress>? own = null;
        IPAddress[] permitted =
        [
            .. resolved.Where(address => ForwardAddresses.Permits(
                policy.LocalForwarding, target.Address, target.Port, address, () => own ??= ForwardAddresses.OwnAddresses())),
        ];
        if (permitted.Length == 0)
        {
            return (null, resolved.Length == 0 ? "the name has no address" : "the name resolves only to addresses the policy does not grant");
        }

        string failure = "";
        foreach (IPAddress address in permitted)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.NoDelay = true;
                await socket.ConnectAsync(new IPEndPoint(address, (int)target.Port), cancellationToken).ConfigureAwait(false);
                return (socket, "");
            }
            catch (SocketException e)
            {
                socket.Dispose();
                failure = "the destination failed: " + e.SocketErrorCode;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        return (null, failure);
    }

    private static async Task<(Socket?, string)> ConnectPathAsync(string path, CancellationToken cancellationToken)
    {
        // A relative path would mean something in this process's directory, which no grant is about.
        if (!Path.IsPathFullyQualified(path))
        {
            return (null, "the socket path is not absolute");
        }

        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
            return (socket, "");
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async ValueTask GlobalRequestAsync(GlobalRequestReceived received, SshDriver driver, CancellationToken cancellationToken)
    {
        bool success = false;
        byte[] response = [];
        Listener? started = null;
        switch (_authenticated && _policy is not null ? received.Request : null)
        {
            case TcpipForwardRequest forward:
                started = Listen(new ListenKey(forward.Address, forward.Port, Path: false), received.Request.RequestName);
                success = started is not null;
                if (success && forward.Port == 0)
                {
                    response = new byte[4];
                    BinaryPrimitives.WriteUInt32BigEndian(response, started!.Key.Port);
                }

                break;
            case StreamLocalForwardRequest forward:
                started = Listen(new ListenKey(forward.SocketPath, 0, Path: true), received.Request.RequestName);
                success = started is not null;
                break;
            case CancelTcpipForwardRequest cancel:
                success = Cancel(new ListenKey(cancel.Address, cancel.Port, Path: false));
                break;
            case CancelStreamLocalForwardRequest cancel:
                success = Cancel(new ListenKey(cancel.SocketPath, 0, Path: true));
                break;
        }

        if (received.WantReply)
        {
            await CommandAsync(driver, engine => engine.ReplyToGlobalRequest(success, response), cancellationToken).ConfigureAwait(false);
        }

        // Only now: a client that asked for any port learns which from the reply, before the first connection to it.
        started?.Accept(this, driver);
    }

    // Null when refused, which is audited.
    private Listener? Listen(ListenKey key, string request)
    {
        SshPrincipal principal = _principal!;
        SshServerLimits limits = _state.Settings.ServerLimits;
        string? refusal = null;
        Listener? listener = null;
        lock (_lock)
        {
            if (!GrantsListen(key, _policy!))
            {
                refusal = "the policy does not grant it";
            }
            else if (_closed || _draining)
            {
                refusal = "the server is stopping";
            }
            else if (_listeners.Count >= limits.MaxListenersPerConnection)
            {
                refusal = "too many listeners on this connection";
            }
            else if (!_state.TryStartListener(principal))
            {
                refusal = "the principal has too many listeners";
            }
            else
            {
                try
                {
                    listener = key.Path ? Listener.OnPath(key, principal) : Listener.OnPort(key, principal, _policy!.AllowGatewayPorts);
                    if (!_listeners.TryAdd(listener.Key, listener))
                    {
                        listener.Close();
                        listener = null;
                        refusal = "it is already listened on";
                    }
                }
                catch (Exception e)
                {
                    refusal = "cannot listen: " + (e is SocketException socket ? socket.SocketErrorCode.ToString() : e.Message);
                }

                if (listener is null)
                {
                    _state.EndListener(principal);
                }
            }
        }

        if (listener is null)
        {
            Refuse(request, refusal!, key.ToString());
        }
        else
        {
            AuditForward(principal, request, listener.Key.ToString(), null, null, closed: false);
        }

        return listener;
    }

    private bool Cancel(ListenKey key)
    {
        Listener? listener;
        lock (_lock)
        {
            if (!_listeners.Remove(key, out listener))
            {
                return false;
            }
        }

        Stop(listener);
        return true;
    }

    private void Stop(Listener listener)
    {
        listener.Close();
        _state.EndListener(listener.Principal);
        AuditForward(listener.Principal, listener.Key.Path ? "streamlocal-forward@openssh.com" : "tcpip-forward", listener.Key.ToString(), null, null, closed: true);
    }

    private void CloseListeners()
    {
        Listener[] listeners;
        lock (_lock)
        {
            listeners = [.. _listeners.Values];
            _listeners.Clear();
        }

        foreach (Listener listener in listeners)
        {
            Stop(listener);
        }
    }

    // One connection has arrived at a listener.
    private void Accepted(Listener listener, Socket socket, SshDriver driver)
    {
        if (listener.IsX11)
        {
            AcceptedX11(listener, socket, driver);
            return;
        }

        ChannelOpenData data;
        string? originator = null;
        try
        {
            if (listener.PrivateDirectory is not null)
            {
                data = new AuthAgentOpenData();
            }
            else if (listener.Key.Path)
            {
                data = new ForwardedStreamLocalOpenData(listener.Key.Address, "");
            }
            else
            {
                socket.NoDelay = true;
                var from = (IPEndPoint)socket.RemoteEndPoint!;
                originator = from.ToString();

                // RFC 4254 §7.2: the address is the one that was asked for, which is how the client knows the forward.
                data = new ForwardedTcpipOpenData(listener.Key.Address, listener.Key.Port, from.Address.ToString(), (uint)from.Port);
            }
        }
        catch (SocketException)
        {
            socket.Dispose();
            return;
        }

        bool closed;
        lock (_lock)
        {
            closed = _closed;
            if (!closed && TakeRelaySlot() is { } slot)
            {
                Track(Task.Run(() => RunForwardedAsync(listener, socket, slot, data, originator, driver, ForwardStop.Token)));
                return;
            }
        }

        if (!closed)
        {
            Refuse("channel " + data.ChannelType, TooManyRelays, listener.Key.ToString());
        }

        SocketAbort.Abort(socket);
    }

    private async Task RunForwardedAsync(
        Listener listener, Socket socket, RelaySlot slot, ChannelOpenData data, string? originator, SshDriver driver, CancellationToken stop)
    {
        using RelaySlot held = slot;
        SshChannelStreams? streams = null;
        try
        {
            await driver.InvokeCoreAsync(
                engine =>
                {
                    streams = driver.OpenStreams(engine.OpenChannel(data));
                    streams.Channel.AwaitOpen();
                    return true;
                },
                CancellationToken.None).ConfigureAwait(false);

            // A client that never answers holds one of its own channels and no socket.
            await streams!.Channel.Opened.WaitAsync(ForwardConnectWait, _state.Time, stop)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (e is SshException or ObjectDisposedException or InvalidOperationException or TimeoutException or OperationCanceledException)
        {
            if (!stop.IsCancellationRequested)
            {
                Refuse("channel " + data.ChannelType, "the client's channel did not open: " + e.GetType().Name, listener.Key.ToString());
            }

            streams?.Channel.Close();
            SocketAbort.Abort(socket);
            return;
        }

        await RelayAsync(socket, streams, held, listener.Principal, data.ChannelType, listener.Key.ToString(), null, originator, stop)
            .ConfigureAwait(false);
    }

    // A Unix socket in a directory of its own that only the server's user can enter; each connection to it becomes an
    // auth-agent@openssh.com channel to the client (OpenSSH PROTOCOL.agent).
    private async ValueTask OfferAgentAsync(
        uint channel, Session session, bool wantReply, SshDriver driver, CancellationToken cancellationToken)
    {
        Listener? agent = null;
        bool offered = false;
        string? refusal = null;
        lock (_lock)
        {
            if (_policy is not { AllowAgentForwarding: true })
            {
                refusal = "the policy does not grant it";
            }
            else if (_closed || _draining || _sessions.GetValueOrDefault(channel) != session || session.State.IsStarted)
            {
                refusal = "the session takes no agent now";
            }
            else if (session.Agent is not null)
            {
                offered = true;
            }
            else
            {
                try
                {
                    session.Agent = agent = Listener.ForAgent(_principal!);
                    offered = true;
                }
                catch (Exception e) when (e is IOException or SocketException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException)
                {
                    refusal = "cannot listen: " + e.GetType().Name;
                }
            }
        }

        if (refusal is not null)
        {
            Refuse("auth-agent-req@openssh.com", refusal);
        }

        if (wantReply)
        {
            await ChannelCommandAsync(driver, engine => engine.ReplyToChannelRequest(channel, offered), cancellationToken).ConfigureAwait(false);
        }

        if (agent is not null)
        {
            AuditForward(agent.Principal, "auth-agent-req@openssh.com", agent.Key.Address, null, null, closed: false);
            agent.Accept(this, driver);
        }
    }

    private void RemoveAgent(Session session)
    {
        Listener? agent;
        lock (_lock)
        {
            agent = session.Agent;
            session.Agent = null;
        }

        if (agent is not null)
        {
            agent.Close();
            AuditForward(agent.Principal, "auth-agent-req@openssh.com", agent.Key.Address, null, null, closed: true);
        }
    }

    // Called under _lock: handler and forwarding tasks are waited for together.
    private void Track(Task task)
    {
        _handlers.Add(task);
        _ = task.ContinueWith(
            done =>
            {
                _ = done.Exception;
                lock (_lock)
                {
                    _handlers.Remove(done);
                }
            },
            TaskScheduler.Default);
    }

    private void AuditForward(SshPrincipal principal, string type, string target, string? address, string? originator, bool closed) =>
        _state.Audit(new SshForwardAudit(_state.Time.GetUtcNow(), _id, _remoteEndPoint, principal.WithoutState(), type, target)
        {
            Address = address,
            Originator = originator,
            Closed = closed,
        });

    private static string Name(string host, uint port) => host + ":" + port.ToString(CultureInfo.InvariantCulture);

    private sealed class RelaySlot(ServerConnection connection) : IDisposable
    {
        private bool _released;

        public void Dispose()
        {
            lock (connection._lock)
            {
                if (!_released)
                {
                    _released = true;
                    connection._relays--;
                }
            }
        }
    }

    /// <summary>A listener as the client names it: an address and port, or a socket path.</summary>
    private readonly record struct ListenKey(string Address, uint Port, bool Path)
    {
        public override string ToString() => Path ? Address : Name(Address, Port);
    }

    private sealed partial class Listener(ListenKey key, SshPrincipal principal, Socket[] sockets)
    {
        private readonly Socket[] _sockets = sockets;
        // Never disposed, like the connection's own.
        private CancellationTokenSource Closing { get; } = new();

        public ListenKey Key { get; } = key;

        public SshPrincipal Principal { get; } = principal;

        /// <summary>The directory made for an agent socket or an Xauthority file, removed with it; null for a forward.</summary>
        public string? PrivateDirectory { get; private init; }

        public static Listener ForAgent(SshPrincipal principal)
        {
            if (OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("a socket cannot be restricted to its user here");
            }

            // mkdtemp(3): mode 0700, so nobody else reaches the socket at any moment.
            string directory = Directory.CreateTempSubdirectory("onessh-agent-").FullName;
            try
            {
                Listener made = OnPath(new ListenKey(System.IO.Path.Combine(directory, "agent"), 0, Path: true), principal);
                return new Listener(made.Key, principal, made._sockets) { PrivateDirectory = directory };
            }
            catch
            {
                Directory.Delete(directory, recursive: true);
                throw;
            }
        }

        public static Listener OnPort(ListenKey key, SshPrincipal principal, bool gatewayPorts)
        {
            if (key.Port > 65535)
            {
                throw new ArgumentException("no such port");
            }

            IPAddress[] addresses = ForwardAddresses.ListenOn(key.Address, gatewayPorts)
                ?? throw new ArgumentException("the listen address is neither an address nor localhost");

            // With port 0 the port the first address got may be taken on the second; another one is then tried.
            for (int attempt = 1; ; attempt++)
            {
                var bound = new List<Socket>();
                int port = (int)key.Port;
                try
                {
                    SocketException? missing = null;
                    foreach (IPAddress address in addresses)
                    {
                        Socket? socket = null;
                        try
                        {
                            socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                            {
                                socket.DualMode = false;
                            }

                            socket.Bind(new IPEndPoint(address, port));
                            socket.Listen();
                            port = ((IPEndPoint)socket.LocalEndPoint!).Port;
                            bound.Add(socket);
                        }
                        catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressFamilyNotSupported or SocketError.AddressNotAvailable)
                        {
                            // A host without IPv6, say: the other family still serves.
                            socket?.Dispose();
                            missing = e;
                        }
                        catch
                        {
                            socket?.Dispose();
                            throw;
                        }
                    }

                    return bound.Count > 0 ? new Listener(key with { Port = (uint)port }, principal, [.. bound]) : throw missing!;
                }
                catch (SocketException)
                {
                    bound.ForEach(s => s.Dispose());
                    if (key.Port != 0 || attempt >= 10)
                    {
                        throw;
                    }
                }
            }
        }

        public static Listener OnPath(ListenKey key, SshPrincipal principal)
        {
            if (OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("a socket cannot be restricted to its user here");
            }

            if (!System.IO.Path.IsPathFullyQualified(key.Address))
            {
                throw new ArgumentException("the socket path is not absolute");
            }

            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                // Fails on any file already there. Nobody can connect between this and Listen, by when only the user may.
                socket.Bind(new UnixDomainSocketEndPoint(key.Address));
                File.SetUnixFileMode(key.Address, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                socket.Listen();
                return new Listener(key, principal, [socket]);
            }
            catch
            {
                // Disposing removes the socket file, if this bound it.
                socket.Dispose();
                throw;
            }
        }

        public void Accept(ServerConnection connection, SshDriver driver)
        {
            foreach (Socket socket in _sockets)
            {
                _ = AcceptAsync(connection, socket, driver);
            }
        }

        private async Task AcceptAsync(ServerConnection connection, Socket listening, SshDriver driver)
        {
            try
            {
                await SshServerListener.AcceptLoopAsync(
                    listening.AcceptAsync, accepted => connection.Accepted(this, accepted, driver), Closing.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // Closed.
            }
        }

        public CancellationToken Closed => Closing.Token;

        public void Close()
        {
            Closing.Cancel();
            foreach (Socket socket in _sockets)
            {
                socket.Dispose();
            }

            if (PrivateDirectory is not null)
            {
                try
                {
                    Directory.Delete(PrivateDirectory, recursive: true);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // Gone already, or not ours to remove any more.
                }
            }
        }
    }
}
