using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>A forward that listens here: to one destination, or as a SOCKS proxy when there is none.</summary>
internal sealed class ListenerForward : Forward
{
    private const int Backlog = 128;

    private readonly SshDriver _driver;
    private readonly SshClientSettings _settings;
    private readonly Func<Socket, ChannelOpenData>? _destination;
    private readonly Socket _listener;

    // One slot per connection, so that accepting waits instead of piling connections up here.
    private readonly SemaphoreSlim _slots;

    private ListenerForward(SshDriver driver, SshClientSettings settings, Socket listener, Func<Socket, ChannelOpenData>? destination)
        : base(settings.Limits.MaxChannels)
    {
        _driver = driver;
        _settings = settings;
        _listener = listener;
        _destination = destination;
        _slots = new SemaphoreSlim(MaxConnections);
        BoundEndPoint = listener.LocalEndPoint!;
    }

    public override EndPoint BoundEndPoint { get; }

    /// <summary>Listens on <paramref name="listen"/> and starts accepting.</summary>
    /// <param name="driver">The SSH connection.</param>
    /// <param name="settings">Its settings.</param>
    /// <param name="listen">An <see cref="IPEndPoint"/> or a <see cref="UnixDomainSocketEndPoint"/>.</param>
    /// <param name="destination">What to open for a connection accepted; null for SOCKS.</param>
    /// <param name="run">The connection's life.</param>
    public static ListenerForward Start(
        SshDriver driver, SshClientSettings settings, EndPoint listen, Func<Socket, ChannelOpenData>? destination, Task run)
    {
        ArgumentNullException.ThrowIfNull(listen);
        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("A browser cannot listen for connections.");
        }

        Socket listener = listen switch
        {
            UnixDomainSocketEndPoint => new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified),
            IPEndPoint ip => new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp),
            _ => throw new ArgumentException("Listen on an IPEndPoint or a UnixDomainSocketEndPoint.", nameof(listen)),
        };
        try
        {
            if (listen is UnixDomainSocketEndPoint && settings.StreamLocalBindUnlink)
            {
                // Removes a file, a socket or a link, and throws for a directory.
                File.Delete(listen.ToString()!);
            }

            listener.Bind(listen);
            if (listen is UnixDomainSocketEndPoint && !OperatingSystem.IsWindows())
            {
                // Set before anyone can connect, which needs Listen.
                const UnixFileMode All = (UnixFileMode)0x1FF;
                File.SetUnixFileMode(listen.ToString()!, All & ~settings.StreamLocalBindMask);
            }

            listener.Listen(Backlog);
        }
        catch
        {
            listener.Dispose();
            throw;
        }

        var forward = new ListenerForward(driver, settings, listener, destination);
        forward.Follow(run);
        _ = forward.AcceptAsync();
        return forward;
    }

    protected override void OnStopped() => _listener.Dispose();

    private async Task AcceptAsync()
    {
        try
        {
            await SshServerListener.AcceptLoopAsync(
                async token =>
                {
                    await _slots.WaitAsync(token).ConfigureAwait(false);
                    try
                    {
                        return await _listener.AcceptAsync(token).ConfigureAwait(false);
                    }
                    catch
                    {
                        _slots.Release();
                        throw;
                    }
                },
                Accept,
                Stopping).ConfigureAwait(false);
            Stop(null);
        }
        catch (Exception ex)
        {
            // After a stop this changes nothing.
            Stop(ex);
        }
    }

    private void Accept(Socket socket)
    {
        if (!TryServe(stop => ServeAsync(socket, stop), () => _slots.Release()))
        {
            SocketAbort.Abort(socket);
        }
    }

    private async Task ServeAsync(Socket socket, CancellationToken stop)
    {
        try
        {
            if (socket.AddressFamily != AddressFamily.Unix)
            {
                socket.NoDelay = true;
            }

            if (_destination is { } destination)
            {
                SshTunnelStream tunnel = await OpenAsync(destination(socket), stop).ConfigureAwait(false);
                await Relay.RunAsync(socket, tunnel, default, stop).ConfigureAwait(false);
            }
            else
            {
                await ServeSocksAsync(socket, stop).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is SshException or IOException or SocketException or OperationCanceledException
            or ObjectDisposedException or InvalidOperationException)
        {
            // This one connection failed; the forward goes on.
            SocketAbort.Abort(socket);
        }
    }

    private async Task<SshTunnelStream> OpenAsync(ChannelOpenData data, CancellationToken stop)
    {
        using var deadline = new CancellationTokenSource(_settings.ConnectTimeout, _settings.TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, deadline.Token);
        return await SshTunnelStream.OpenAsync(_driver, data, linked.Token).ConfigureAwait(false);
    }

    private async Task ServeSocksAsync(Socket socket, CancellationToken stop)
    {
        var socks = new SocksHandshake();
        byte[] buffer = new byte[SocksHandshake.MaxMessageLength];
        (SocksResult Request, int Early)? read;

        using (var deadline = new CancellationTokenSource(_settings.ConnectTimeout, _settings.TimeProvider))
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, deadline.Token))
        {
            read = await SocksProxy.ReadRequestAsync(
                socks, buffer, (into, token) => socket.ReceiveAsync(into, SocketFlags.None, token),
                (reply, token) => new ValueTask(SendAsync(socket, reply, token)), linked.Token).ConfigureAwait(false);
        }

        if (read is not var (result, filled))
        {
            socket.Dispose();
            return;
        }

        SshTunnelStream tunnel;
        try
        {
            var data = new DirectTcpipOpenData(result.Host!, (uint)result.Port, Originator(socket).Address, Originator(socket).Port);
            tunnel = await OpenAsync(data, stop).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SshException or OperationCanceledException or InvalidOperationException && !stop.IsCancellationRequested)
        {
            SshChannelOpenFailureReason reason = (ex as SshChannelOpenException)?.Reason ?? SshChannelOpenFailureReason.ConnectFailed;
            await SendAsync(socket, socks.Answer(reason), stop).ConfigureAwait(false);
            socket.Dispose();
            return;
        }

        try
        {
            await SendAsync(socket, socks.Answer(null), stop).ConfigureAwait(false);
        }
        catch
        {
            tunnel.Dispose();
            throw;
        }

        await Relay.RunAsync(socket, tunnel, buffer.AsMemory(0, filled), stop).ConfigureAwait(false);
    }

    // A reply is a few bytes into an empty send buffer, so one call takes it all.
    internal static async Task SendAsync(Socket socket, byte[] data, CancellationToken cancellationToken)
    {
        for (int sent = 0; sent < data.Length;)
        {
            sent += await socket.SendAsync(data.AsMemory(sent), SocketFlags.None, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Where a connection came from, as a channel open reports it (RFC 4254 section 7.2).</summary>
    public static (string Address, uint Port) Originator(Socket socket) =>
        socket.RemoteEndPoint is IPEndPoint from ? (from.Address.ToString(), (uint)from.Port) : ("127.0.0.1", 0);
}
