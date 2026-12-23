using System.Buffers.Binary;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>A forward the server listens for. Connections it reports are made to a destination here, or, when there is none, to
/// the destination each asks for as a SOCKS client.</summary>
internal sealed class RemoteForward : Forward
{
    private readonly RemoteForwards _table;
    private readonly SshDriver _driver;
    private readonly SshClientSettings _settings;
    private readonly EndPoint? _destination;
    private readonly IReadOnlyList<string>? _permitted;
    private readonly Task _run;
    private Task<GlobalReply>? _request;
    private int _cancelled;

    public RemoteForward(
        RemoteForwards table, SshDriver driver, SshClientSettings settings, string listen, uint port, bool unix, EndPoint? destination, Task run,
        IReadOnlyList<string>? permitted = null)
        : base(settings.Limits.MaxChannels)
    {
        _table = table;
        _driver = driver;
        _settings = settings;
        _destination = destination;
        _permitted = permitted;
        _run = run;
        Listen = listen;
        Port = port;
        IsUnix = unix;
    }

    /// <summary>The address, or the socket path.</summary>
    public string Listen { get; }

    /// <summary>Zero until the server says which port it chose. Written under the driver's lock.</summary>
    public uint Port { get; set; }

    public bool IsUnix { get; }

    public override EndPoint BoundEndPoint => IsUnix
        ? new UnixDomainSocketEndPoint(Listen)
        : IPAddress.TryParse(Listen, out IPAddress? address)
            ? new IPEndPoint(address, (int)Port)
            // RFC 4254 section 7.1: an empty address means every address.
            : new DnsEndPoint(Listen.Length == 0 ? "*" : Listen, (int)Port);

    /// <summary>Asks the server to listen.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        GlobalRequest request = IsUnix ? new StreamLocalForwardRequest(Listen) : new TcpipForwardRequest(Listen, Port);

        // In the table before the request is sent, so that no connection can arrive unknown.
        _table.Add(this);
        try
        {
            _request = await _table.SendAsync(_driver, request, Replied, cancellationToken).ConfigureAwait(false);
            GlobalReply reply = await RemoteForwards.WaitAsync(_request, _run, cancellationToken).ConfigureAwait(false);
            if (!reply.Success || (!IsUnix && Port == 0))
            {
                throw new SshRequestRefusedException(request.RequestName);
            }
        }
        catch (Exception ex)
        {
            Stop(null);
            if (ex is OperationCanceledException && _request is { } pending)
            {
                // The server may still grant it: take it back when it does.
                _ = pending.ContinueWith(
                    t => t.IsCompletedSuccessfully && t.Result.Success ? CancelAsync() : Task.CompletedTask,
                    CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            }

            throw;
        }

        Follow(_run);
    }

    /// <summary>Takes a channel the server opened for this forward. False when it cannot be served.</summary>
    public bool TryAccept(uint channel) => TryServe(stop => _destination is null ? ServeSocksAsync(channel, stop) : ServeAsync(channel, stop));

    protected override void OnStopped() => _table.Remove(this);

    protected override async ValueTask ReleaseAsync()
    {
        if (_request is { IsCompletedSuccessfully: true } request && request.Result.Success)
        {
            await CancelAsync().ConfigureAwait(false);
        }
    }

    // Runs in the event loop, before any channel open the server sends after its reply.
    private void Replied(GlobalReply reply)
    {
        if (reply.Success && !IsUnix && Port == 0 && reply.Data.Length == 4)
        {
            uint chosen = BinaryPrimitives.ReadUInt32BigEndian(reply.Data.Span);

            // A port another forward has already is no answer.
            if (!_table.HasPort(Listen, chosen))
            {
                Port = chosen;
            }
        }
    }

    /// <summary>Asks the server to stop listening and waits for its answer, for at most the connect timeout.</summary>
    private async Task CancelAsync()
    {
        if (_run.IsCompleted || Interlocked.Exchange(ref _cancelled, 1) != 0 || (!IsUnix && Port == 0))
        {
            return;
        }

        GlobalRequest cancel = IsUnix ? new CancelStreamLocalForwardRequest(Listen) : new CancelTcpipForwardRequest(Listen, Port);
        using var deadline = new CancellationTokenSource(_settings.ConnectTimeout, _settings.TimeProvider);
        try
        {
            Task<GlobalReply> sent = await _table.SendAsync(_driver, cancel, null, deadline.Token).ConfigureAwait(false);
            await RemoteForwards.WaitAsync(sent, _run, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SshException or OperationCanceledException or InvalidOperationException or ObjectDisposedException)
        {
            // Gone or silent: there is nothing left to take back.
        }
    }

    // The SOCKS client is at the far end of the channel, so the channel is accepted before anything is known.
    private async Task ServeSocksAsync(uint channel, CancellationToken stop)
    {
        if (Accept(channel) is not { } accepted)
        {
            return;
        }

        using SshTunnelStream tunnel = accepted;
        var socks = new SocksHandshake();
        byte[] buffer = new byte[SocksHandshake.MaxMessageLength];
        ValueTask Reply(byte[] data, CancellationToken token) => tunnel.WriteAsync(data, token);
        (SocksResult Request, int Early)? read;
        using (var deadline = new CancellationTokenSource(_settings.ConnectTimeout, _settings.TimeProvider))
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, deadline.Token))
        {
            read = await SocksProxy.ReadRequestAsync(socks, buffer, tunnel.ReadAsync, Reply, linked.Token).ConfigureAwait(false);
        }

        if (read is not var (request, early))
        {
            return;
        }

        SshChannelOpenFailureReason? failure = null;
        Socket? socket = null;
        try
        {
            // The name comes through the server: it is judged and connected to as what a socket would read it as.
            if (!TryCanonical(request.Host!, out string host) || !Permits(host, request.Port))
            {
                failure = SshChannelOpenFailureReason.AdministrativelyProhibited;
            }
            else
            {
                socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                EndPoint target = IPAddress.TryParse(host, out IPAddress? address)
                    ? new IPEndPoint(address, request.Port)
                    : new DnsEndPoint(host, request.Port);
                if (!await TryConnectAsync(socket, target, stop).ConfigureAwait(false))
                {
                    failure = SshChannelOpenFailureReason.ConnectFailed;
                }
            }

            using (var deadline = new CancellationTokenSource(_settings.ConnectTimeout, _settings.TimeProvider))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, deadline.Token))
            {
                await Reply(socks.Answer(failure), linked.Token).ConfigureAwait(false);
            }

            if (failure is not null || socket is null)
            {
                socket?.Dispose();
                return;
            }

            if (early > 0)
            {
                await ListenerForward.SendAsync(socket, buffer[..early], stop).ConfigureAwait(false);
            }

            await Relay.RunAsync(socket, tunnel, default, stop).ConfigureAwait(false);
        }
        catch
        {
            if (socket is not null)
            {
                SocketAbort.Abort(socket);
            }

            throw;
        }
    }

    // ssh_config(5) PermitRemoteOpen: names are compared as sent, and "*" stands for any host or any port.
    private bool Permits(string host, int port) => _permitted is null || _permitted.Any(entry =>
    {
        int colon = entry.LastIndexOf(':');
        ReadOnlySpan<char> name = entry.AsSpan(0, colon);
        if (name is ['[', .. var inner, ']'])
        {
            name = inner;
        }

        ReadOnlySpan<char> number = entry.AsSpan(colon + 1);
        return (name is "*" || name.SequenceEqual(host)
            // An address is the same one however it is written.
            || (IPAddress.TryParse(name, out _) && TryCanonical(name.ToString(), out string listed)
                && listed.Equals(host, StringComparison.OrdinalIgnoreCase)))
            && (number is "*" || (int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value == port));
    });

    private static bool TryCanonical(string name, out string canonical)
    {
        try
        {
            canonical = HostAddress.Canonical(name);
            return true;
        }
        catch (ArgumentException)
        {
            canonical = string.Empty;
            return false;
        }
    }

    private async Task<bool> TryConnectAsync(Socket socket, EndPoint destination, CancellationToken stop)
    {
        try
        {
            using var deadline = new CancellationTokenSource(_settings.ConnectTimeout, _settings.TimeProvider);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, deadline.Token);
            await socket.ConnectAsync(destination, linked.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            return false;
        }
    }

    private SshTunnelStream? Accept(uint channel)
    {
        SshTunnelStream? tunnel = null;
        _driver.Answer(engine =>
        {
            DriverChannel accepted = _driver.OpenStreams(channel).Channel;
            engine.AcceptChannel(channel);
            tunnel = SshTunnelStream.Accepted(accepted);
        });
        return tunnel;
    }

    private async Task ServeAsync(uint channel, CancellationToken stop)
    {
        Socket socket = _destination is UnixDomainSocketEndPoint
            ? new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified)
            : new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            if (!await TryConnectAsync(socket, _destination!, stop).ConfigureAwait(false))
            {
                _driver.Answer(engine => engine.RejectChannel(channel, SshChannelOpenFailureReason.ConnectFailed));
                socket.Dispose();
                return;
            }

            if (Accept(channel) is not { } tunnel)
            {
                SocketAbort.Abort(socket);
                return;
            }

            await Relay.RunAsync(socket, tunnel, default, stop).ConfigureAwait(false);
        }
        catch
        {
            SocketAbort.Abort(socket);
            throw;
        }
    }
}
