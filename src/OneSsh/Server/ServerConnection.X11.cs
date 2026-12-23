using System.Globalization;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.X11;

namespace RecursiveAI.OneSsh.Server;

internal sealed partial class ServerConnection
{
    // X connections relayed at once for one SSH connection. Any local user can connect to the port, so it is bounded; the client
    // checks the cookie.
    private const int MaxX11Connections = 32;

    // How many display numbers are tried from the offset.
    private const int X11DisplaysTried = 1000;

    private const string X11Subject = "x11-req";

    private int _x11Connections;

    // A display of the session's own: a loopback listener whose connections become x11 channels (RFC 4254 section 6.3.2), and an
    // Xauthority file holding the client's cookie for it.
    private async ValueTask OfferX11Async(
        uint channel, Session session, X11Request request, bool wantReply, SshDriver driver, CancellationToken cancellationToken)
    {
        Listener? made = null;
        string? refusal = null;
        lock (_lock)
        {
            if (_policy is not { AllowX11Forwarding: true })
            {
                refusal = "the policy does not grant it";
            }
            else if (_closed || _draining || _sessions.GetValueOrDefault(channel) != session || session.State.IsStarted || session.X11 is not null)
            {
                refusal = "the session takes no display now";
            }
            else if (OperatingSystem.IsWindows())
            {
                refusal = "X11 forwarding is not served on Windows";
            }
            else if (request.ScreenNumber > XDisplay.MaxScreen)
            {
                refusal = "the screen number is out of range";
            }
            else if (!_state.TryStartListener(_principal!))
            {
                refusal = "the principal has too many listeners";
            }
            else
            {
                try
                {
                    (made, string display, string authority) = Listener.ForX11(_principal!, _state.Settings.X11DisplayOffset, request);
                    session.X11 = made;
                    session.X11Environment = (display, authority);
                }
                catch (Exception e) when (e is IOException or SocketException or UnauthorizedAccessException or ArgumentException or FormatException)
                {
                    _state.EndListener(_principal!);
                    refusal = "cannot set up a display: " + e.GetType().Name;
                }
            }
        }

        if (refusal is not null)
        {
            Refuse(X11Subject, refusal);
        }

        if (wantReply)
        {
            bool offered = made is not null;
            await ChannelCommandAsync(driver, engine => engine.ReplyToChannelRequest(channel, offered), cancellationToken).ConfigureAwait(false);
        }

        if (made is not null)
        {
            AuditForward(made.Principal, X11Subject, made.Key.ToString(), null, null, closed: false);
            made.Accept(this, driver);
        }
    }

    private void AcceptedX11(Listener listener, Socket socket, SshDriver driver)
    {
        lock (_lock)
        {
            if (!_closed && !listener.Closed.IsCancellationRequested && !(listener.SingleConnection && listener.Taken)
                && _x11Connections < MaxX11Connections && socket.RemoteEndPoint is IPEndPoint from && TakeRelaySlot() is { } slot)
            {
                socket.NoDelay = true;
                listener.Taken = true;
                _x11Connections++;
                var data = new X11OpenData(from.Address.ToString(), (uint)from.Port);
                Track(Task.Run(async () =>
                {
                    // Ends with the session as well as with the connection.
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(ForwardStop.Token, listener.Closed);
                    try
                    {
                        await RunForwardedAsync(listener, socket, slot, data, from.ToString(), driver, stop.Token).ConfigureAwait(false);
                    }
                    finally
                    {
                        lock (_lock)
                        {
                            _x11Connections--;
                        }
                    }
                }));
                return;
            }
        }

        ForwardRelay.Abort(socket);
    }

    private void RemoveX11(Session session)
    {
        Listener? x11;
        lock (_lock)
        {
            x11 = session.X11;
            session.X11 = null;
            session.X11Environment = null;
        }

        if (x11 is not null)
        {
            x11.Close();
            _state.EndListener(x11.Principal);
            AuditForward(x11.Principal, X11Subject, x11.Key.ToString(), null, null, closed: true);
        }
    }

    private sealed partial class Listener
    {
        public bool IsX11 { get; private init; }

        /// <summary>After the first connection every other is closed. The port stays held until the session ends, so that no
        /// later session gets a number this one's programs still name.</summary>
        public bool SingleConnection { get; private init; }

        /// <summary>Whether a connection was taken. Guarded by the connection's lock.</summary>
        public bool Taken { get; set; }

        public static (Listener Listener, string Display, string AuthorityFile) ForX11(SshPrincipal principal, int offset, X11Request request)
        {
            byte[] cookie = Convert.FromHexString(request.AuthCookie);
            int last = (int)Math.Min(XDisplay.MaxNumber, (long)offset + X11DisplaysTried - 1);
            Listener? bound = null;
            int number;
            for (number = offset; ; number++)
            {
                try
                {
                    // Every loopback address or none: a client told "localhost" must not reach another's listener on the other one.
                    bound = OnPort(new ListenKey("localhost", (uint)(XDisplay.BasePort + number), Path: false), principal, gatewayPorts: false);
                    break;
                }
                catch (SocketException) when (number < last)
                {
                }
            }

            string? directory = null;
            try
            {
                // mkdtemp(3): mode 0700. The file is 0600 from the moment it exists.
                directory = Directory.CreateTempSubdirectory("onessh-x11-").FullName;
                string authority = System.IO.Path.Combine(directory, "Xauthority");
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                using (var file = new FileStream(authority, options))
                {
                    file.Write(XAuthority.Create(Dns.GetHostName(), number, request.AuthProtocol, cookie));
                }

                string display = string.Create(CultureInfo.InvariantCulture, $"localhost:{number}.{request.ScreenNumber}");
                var listener = new Listener(bound.Key, principal, bound._sockets)
                {
                    PrivateDirectory = directory,
                    IsX11 = true,
                    SingleConnection = request.SingleConnection,
                };
                return (listener, display, authority);
            }
            catch
            {
                bound.Close();
                if (directory is not null)
                {
                    Directory.Delete(directory, recursive: true);
                }

                throw;
            }
        }
    }
}
