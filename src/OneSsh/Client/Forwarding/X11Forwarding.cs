using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.X11;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>Takes the <c>x11</c> channels a server opens (RFC 4254 section 6.3.2) to the display a session named. An <c>x11</c>
/// channel does not say which session it is for, so each session has a cookie of its own, and the cookie says.</summary>
internal sealed class X11Forwarding(SshClientSettings settings)
{
    /// <summary>The most X connections served at once.</summary>
    public const int MaxChannels = 32;

    private const int CookieLength = 16;

    private readonly Lock _gate = new();
    private readonly List<Grant> _grants = [];
    private int _open;

    /// <summary>Reads the display's cookie and makes one for the server. The grant takes channels from now on, until it is
    /// disposed.</summary>
    public async Task<Grant> GrantAsync(SshX11Forwarding x11, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("A browser cannot reach an X display.");
        }

        if (!XDisplay.TryParse(x11.Display, !OperatingSystem.IsWindows(), File.Exists, out XDisplay? display))
        {
            throw new ArgumentException($"'{x11.Display}' does not name an X display.", nameof(x11));
        }

        byte[]? cookie = await ReadCookieAsync(x11.AuthorityFile, display!, cancellationToken).ConfigureAwait(false);
        var grant = new Grant(this, display!, cookie, RandomNumberGenerator.GetBytes(CookieLength), x11.SingleConnection);
        lock (_gate)
        {
            _grants.Add(grant);
        }

        return grant;
    }

    /// <summary>Takes a channel the server opened. False when no session forwards a display or too many channels are open: the
    /// caller refuses it.</summary>
    public bool TryAccept(uint channel, SshDriver driver, CancellationToken closing)
    {
        lock (_gate)
        {
            if (_grants.Count == 0 || _open >= MaxChannels)
            {
                return false;
            }

            _open++;
        }

        // Off the event loop. A failure is this channel's alone.
        _ = Task.Run(() => ServeAsync(channel, driver, closing), CancellationToken.None)
            .ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
        return true;
    }

    private async Task ServeAsync(uint channel, SshDriver driver, CancellationToken closing)
    {
        try
        {
            SshTunnelStream? tunnel = null;
            driver.Answer(engine =>
            {
                DriverChannel accepted = driver.OpenStreams(channel).Channel;
                engine.AcceptChannel(channel);
                tunnel = SshTunnelStream.Accepted(accepted);
            });
            if (tunnel is null)
            {
                return;
            }

            await using (tunnel.ConfigureAwait(false))
            {
                await ForwardAsync(tunnel, closing).ConfigureAwait(false);
            }
        }
        finally
        {
            lock (_gate)
            {
                _open--;
            }
        }
    }

    // Nothing reaches the display, and it is not connected to, before the setup showed a cookie we made.
    private async Task ForwardAsync(SshTunnelStream tunnel, CancellationToken closing)
    {
        using var deadline = new CancellationTokenSource(settings.ConnectTimeout, settings.TimeProvider);
        using var opening = CancellationTokenSource.CreateLinkedTokenSource(closing, deadline.Token);
        byte[] buffer = new byte[XSetup.MaxLength];
        Socket? socket = null;
        try
        {
            int filled = 0;
            int used = 0;
            XSetup? setup = null;
            while (used == 0)
            {
                int count = await tunnel.ReadAsync(buffer.AsMemory(filled), opening.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    return;
                }

                filled += count;
                used = XSetup.TryRead(buffer.AsSpan(0, filled), out setup);
            }

            if (used < 0 || Claim(setup!) is not { } claim)
            {
                return;
            }

            using var live = CancellationTokenSource.CreateLinkedTokenSource(closing, claim.Grant.Ended);
            using var connecting = CancellationTokenSource.CreateLinkedTokenSource(live.Token, deadline.Token);
            socket = await ConnectAsync(claim.Grant.Display, connecting.Token).ConfigureAwait(false);

            byte[] first = (setup! with
            {
                AuthorizationName = claim.Cookie is null ? [] : Encoding.ASCII.GetBytes(XAuthority.CookieProtocol),
                AuthorizationData = claim.Cookie ?? [],
            }).Encode();
            try
            {
                await SendAsync(socket, first, connecting.Token).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(first);
                CryptographicOperations.ZeroMemory(claim.Cookie);
            }

            await SendAsync(socket, buffer.AsMemory(used, filled - used), connecting.Token).ConfigureAwait(false);

            // The relay owns both ends from here.
            Socket relayed = socket;
            socket = null;
            await Relay.RunAsync(relayed, tunnel, ReadOnlyMemory<byte>.Empty, live.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or IOException or SshException or OperationCanceledException or ObjectDisposedException)
        {
            // This connection only.
        }
        finally
        {
            socket?.Dispose();
        }
    }

    private (Grant Grant, byte[]? Cookie)? Claim(XSetup setup)
    {
        if (!setup.AuthorizationName.AsSpan().SequenceEqual("MIT-MAGIC-COOKIE-1"u8))
        {
            return null;
        }

        lock (_gate)
        {
            Grant? found = null;
            foreach (Grant grant in _grants)
            {
                if (CryptographicOperations.FixedTimeEquals(setup.AuthorizationData, grant.Fake))
                {
                    found = grant;
                }
            }

            if (found is null || (found.Single && found.Used))
            {
                return null;
            }

            found.Used = true;
            return (found, found.Real?.ToArray());
        }
    }

    private static async Task SendAsync(Socket socket, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        while (!data.IsEmpty)
        {
            data = data[await socket.SendAsync(data, SocketFlags.None, cancellationToken).ConfigureAwait(false)..];
        }
    }

    private static async Task<Socket> ConnectAsync(XDisplay display, CancellationToken cancellationToken)
    {
        var socket = display.SocketPath is null
            ? new Socket(SocketType.Stream, ProtocolType.Tcp)
            : new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            if (display.SocketPath is { } path)
            {
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                socket.NoDelay = true;
                await socket.ConnectAsync(display.Host!, display.Port, cancellationToken).ConfigureAwait(false);
            }

            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // Without a cookie the display is asked without one, so every failure here is the same as no entry.
    private static async Task<byte[]?> ReadCookieAsync(string? file, XDisplay display, CancellationToken cancellationToken)
    {
        if (file is null)
        {
            return null;
        }

        byte[] content;
        try
        {
            var info = new FileInfo(file);
            if (!info.Exists || FileSize.Of(info) > XAuthority.MaxFileLength)
            {
                return null;
            }

            content = await File.ReadAllBytesAsync(file, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }

        IPAddress[] addresses = [];
        if (display.Host is { } host)
        {
            try
            {
                addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
            }
        }

        bool local = display.Host is null || addresses.Any(IPAddress.IsLoopback);
        try
        {
            return XAuthority.FindCookie(content, display.Number, Encoding.UTF8.GetBytes(Dns.GetHostName()), local, addresses);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>What one session lent. Disposing ends its channels and takes no more.</summary>
    internal sealed class Grant : IDisposable
    {
        private readonly X11Forwarding _owner;

        // Never disposed: a channel being served may still link to the token.
        private readonly CancellationTokenSource _ended = new();

        public Grant(X11Forwarding owner, XDisplay display, byte[]? real, byte[] fake, bool single)
        {
            _owner = owner;
            Display = display;
            Real = real;
            Fake = fake;
            Single = single;
            Request = new X11Request(single, XAuthority.CookieProtocol, Convert.ToHexStringLower(fake), (uint)display.Screen);
        }

        public X11Request Request { get; }

        public XDisplay Display { get; }

        public byte[]? Real { get; }

        public byte[] Fake { get; }

        public bool Single { get; }

        public bool Used { get; set; }

        public CancellationToken Ended => _ended.Token;

        public void Dispose()
        {
            lock (_owner._gate)
            {
                if (!_owner._grants.Remove(this))
                {
                    return;
                }

                CryptographicOperations.ZeroMemory(Real);
                CryptographicOperations.ZeroMemory(Fake);
            }

            _ended.Cancel();
        }
    }
}
