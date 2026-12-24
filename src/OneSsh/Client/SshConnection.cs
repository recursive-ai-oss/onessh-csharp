using System.Buffers;
using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client.Forwarding;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>An authenticated client connection. Every method may be used concurrently; each session or forward gets its own
/// channel. Disposing disconnects.</summary>
public sealed partial class SshConnection : IAsyncDisposable
{
    // Kept from the standard error of RunLinesAsync, for the exception of a command that fails.
    private const int LinesErrorBytes = 64 * 1024;

    private static readonly TimeSpan HostKeyUpdateGrace = TimeSpan.FromSeconds(2);

    private readonly SshDriver _driver;
    private readonly SshClientSettings _settings;
    private readonly Task _run;
    private readonly RemoteForwards _forwards;
    private readonly ClientEventHandler _handler;
    private Task _jumpsClosed = Task.CompletedTask;

    private SshConnection(SshDriver driver, SshClientSettings settings, Task run, ClientEventHandler handler)
    {
        _handler = handler;
        _forwards = handler.Forwards;
        _driver = driver;
        _settings = settings;
        _run = run;
    }

    /// <summary>What the latest key exchange agreed, and with whom: it changes when the connection rekeys.</summary>
    public SshTransportInfo TransportInfo => _handler.Transport ?? throw new InvalidOperationException("No key exchange has completed.");

    /// <summary>Connects, verifies the host key and authenticates.</summary>
    /// <remarks>The transport comes from <see cref="SshClientSettings.OpenTransport"/> or a TCP connection, opened within
    /// <see cref="SshClientSettings.ConnectTimeout"/>. Authentication is held to <see cref="SshLimits.AuthenticationTimeout"/>.</remarks>
    /// <exception cref="TimeoutException">The transport did not open in time.</exception>
    /// <exception cref="SocketException">The TCP connection failed.</exception>
    /// <exception cref="SshException">The host key was not trusted, no algorithm was shared, authentication failed or the server
    /// broke off; see the derived types.</exception>
    public static async Task<SshConnection> ConnectAsync(SshClientSettings settings, CancellationToken cancellationToken = default)
    {
        Validate(settings);
        if (!settings.JumpHosts.IsDefaultOrEmpty)
        {
            return await JumpChain.ConnectAsync(settings, cancellationToken).ConfigureAwait(false);
        }

        return await ConnectOpeningAsync(settings, () => OpenTransportAsync(settings, cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    // A server with several host keys shows one; a fingerprint pin of another type would read as a changed key. So it is asked for
    // each other type, over a new transport, and every key shown is still put to the verifier.
    internal static async Task<SshConnection> ConnectOpeningAsync(
        SshClientSettings settings, Func<Task<Stream>> open, CancellationToken cancellationToken)
    {
        try
        {
            return await ConnectOverAsync(await open().ConfigureAwait(false), settings, cancellationToken).ConfigureAwait(false);
        }
        catch (SshHostKeyMismatchException first) when (!first.Revoked && SshHostKeyVerifiers.HasUntypedPin(settings.HostKeyVerifier))
        {
            foreach (string type in HostKeyAlgorithmNames.KeyTypes.Where(t => t != first.HostKey.TypeName))
            {
                IReadOnlyList<string> names = HostKeyAlgorithmNames.ForKeyType(type);
                ImmutableArray<string> only = [.. settings.Algorithms.HostKey.Where(a => names.Contains(a) && Algorithms.SshAlgorithms.IsAvailable(a))];
                if (only.IsEmpty)
                {
                    continue;
                }

                SshClientSettings narrowed = settings with { Algorithms = settings.Algorithms with { HostKey = only } };
                try
                {
                    return await ConnectOverAsync(await open().ConfigureAwait(false), narrowed, cancellationToken).ConfigureAwait(false);
                }
                catch (SshHostKeyException)
                {
                }
                catch (SshNegotiationException e) when (e.Category == SshAlgorithmCategory.HostKey)
                {
                }
            }

            throw;
        }
    }

    /// <summary>The same over a duplex stream the caller already opened; the connection owns it, and disposes it when connecting
    /// fails.</summary>
    /// <remarks><see cref="SshClientSettings.JumpHosts"/> must be empty: the stream is already the way to the server.</remarks>
    public static async Task<SshConnection> ConnectAsync(Stream transport, SshClientSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        if (settings is { JumpHosts.IsDefaultOrEmpty: false })
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw new ArgumentException("A connection over a given stream cannot use jump hosts.", nameof(settings));
        }

        return await ConnectOverAsync(transport, settings, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<SshConnection> ConnectOverAsync(Stream transport, SshClientSettings settings, CancellationToken cancellationToken)
    {
        SshEngine engine;
        int tooSmall;
        try
        {
            Validate(settings);
            // ssh_config(5) RequiredRSASize: smaller keys of ours are passed over.
            ImmutableArray<SshCredential> credentials = [.. settings.Credentials.Where(c => c is not SshPublicKeyCredential key
                || key.PublicKey.Type != SshKeyType.Rsa || key.PublicKey.KeySizeBits >= settings.MinimumRsaKeyBits)];
            tooSmall = settings.Credentials.Length - credentials.Length;
            if (settings.HostKeyVerifier is ConfiguredHostKeyVerifier { Prepare: { } prepare })
            {
                await prepare(settings.Host, settings.Port, cancellationToken).ConfigureAwait(false);
            }

            engine = SshEngine.CreateClient(new SshClientEngineOptions
            {
                UserName = settings.UserName,
                Credentials = credentials,
                Algorithms = OfferFor(settings),
                Limits = settings.Limits,
                KeystrokeInterval = settings.KeystrokeInterval,
                ChannelTimeouts = settings.ChannelTimeouts,
            });
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        try
        {
            return await HandshakeAsync(new EngineAdapter(engine), transport, settings, cancellationToken).ConfigureAwait(false);
        }
        catch (SshAuthenticationException ex) when (tooSmall > 0 || settings.CredentialNotes is not null)
        {
            string? small = tooSmall > 0
                ? $"{tooSmall} RSA key(s) under {settings.MinimumRsaKeyBits} bits were not offered; use larger keys or lower RequiredRSASize (SshClientSettings.MinimumRsaKeyBits)."
                : null;
            throw new SshAuthenticationException(ex.UserName, ex.MethodsTried, ex.MethodsAllowed,
                string.Join(' ', new[] { ex.Hint, small, settings.CredentialNotes }.OfType<string>()));
        }
    }

    // ssh_config(5): ConnectTimeout covers the handshake and key exchange too. It ends when the server's host key arrives.
    private static async Task<SshConnection> HandshakeAsync(
        IProtocolEngine engine, Stream transport, SshClientSettings settings, CancellationToken cancellationToken)
    {
        if (settings.HandshakeTimeout is not { } timeout || settings.HostKeyVerifier is not ConfiguredHostKeyVerifier verifier)
        {
            return await ConnectAsync(engine, transport, settings, cancellationToken).ConfigureAwait(false);
        }

        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshake.CancelAfter(timeout);
        verifier.Reached = () => handshake.CancelAfter(Timeout.InfiniteTimeSpan);
        try
        {
            return await ConnectAsync(engine, transport, settings, handshake.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && handshake.IsCancellationRequested)
        {
            throw new TimeoutException($"Connecting to {settings.Host}:{settings.Port} took longer than ConnectTimeout ({timeout}).", ex);
        }
        finally
        {
            verifier.Reached = null;
        }
    }

    internal static async Task<SshConnection> ConnectAsync(IProtocolEngine engine, Stream transport, SshClientSettings settings, CancellationToken cancellationToken)
    {
        var handler = new ClientEventHandler(settings) { Peer = (transport as SshTcpStream)?.Peer };
        var driver = new SshDriver(engine, transport, handler, settings.TimeProvider, settings.Limits)
        {
            TracksIdleChannels = !settings.ChannelTimeouts.IsEmpty,
            Lingers = true,
        };
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            Task run = driver.RunAsync(CancellationToken.None);

            // Looked at again by disposal; a connection lost while idle must not surface as an unobserved exception.
            _ = run.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            await Task.WhenAny(handler.Authenticated, run).WaitAsync(cancellationToken).ConfigureAwait(false);
            if (!handler.Authenticated.IsCompleted)
            {
                await run.ConfigureAwait(false);
                throw new SshDisconnectedException(SshDisconnectReason.ByApplication, "the connection closed before authentication", byPeer: false);
            }

            return new SshConnection(driver, settings, run, handler);
        }
        catch
        {
            await driver.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Runs a command and collects its output. A non-zero exit is a result, not an exception. The command gets end of
    /// file on its standard input. Cancelling asks the server to end the program with signal <c>TERM</c>, then closes the
    /// channel; a server that does not pass signals on leaves it running.</summary>
    /// <remarks>On a connection made from <c>ssh_config</c>, this follows the file as <c>ssh host command</c> does:
    /// <c>SessionType subsystem</c> makes the text the name of a subsystem, <c>RequestTTY force</c> asks for a terminal, and
    /// <c>SessionType none</c> or a <c>RemoteCommand</c> is an error. <see cref="ExecuteAsync(SshCommand, CancellationToken)"/>
    /// does what it is told.</remarks>
    /// <exception cref="SshOutputLimitException">The output passed <see cref="SshClientSettings.MaxCollectedOutputBytes"/>.</exception>
    /// <exception cref="SshConfigurationException">The connection's configuration rules out running a command.</exception>
    public async Task<SshResult> RunAsync(string command, CancellationToken cancellationToken = default)
    {
        await using SshSession session = await StartConfiguredAsync(command, errorLimit: null, cancellationToken).ConfigureAwait(false);
        try
        {
            return await CollectResultAsync(session, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await ClientSession.TerminateAsync(session, _settings.TimeProvider).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<SshSession> StartConfiguredAsync(string command, int? errorLimit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        SshSessionDefaults? defaults = _settings.SessionDefaults;
        defaults?.Require(command);
        if (defaults?.Subsystem == true)
        {
            return await OpenSubsystemAsync(command, cancellationToken).ConfigureAwait(false);
        }

        var request = new SshCommand(command) { StandardErrorBufferLimit = errorLimit };
        if (defaults?.RequestTty == "force")
        {
            request = request with { Terminal = new PtyRequest(defaults.Terminal, 80, 24, 0, 0, ReadOnlyMemory<byte>.Empty) };
        }

        return await ExecuteAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<SshResult> CollectResultAsync(SshSession session, CancellationToken cancellationToken)
    {
        await session.StandardInput.DisposeAsync().ConfigureAwait(false);

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var budget = new OutputBudget(_settings.MaxCollectedOutputBytes);
        Task<ReadOnlyMemory<byte>> output = CollectAsync(session.StandardOutput, budget, stop);
        Task<ReadOnlyMemory<byte>> error = CollectAsync(session.StandardError, budget, stop);
        await ((Task)Task.WhenAll(output, error)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        cancellationToken.ThrowIfCancellationRequested();

        // The failure that stopped the other reader, not that reader's cancellation.
        Task<ReadOnlyMemory<byte>> first = output.IsFaulted || (output.IsCanceled && !error.IsFaulted) ? output : error;
        Task<ReadOnlyMemory<byte>> second = first == output ? error : output;
        ReadOnlyMemory<byte> a = await first.ConfigureAwait(false);
        ReadOnlyMemory<byte> b = await second.ConfigureAwait(false);
        SshExit exit = await session.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return new SshResult(exit.Status, exit.Signal, first == output ? a : b, first == output ? b : a);
    }

    /// <summary>Runs a command and yields standard output line by line as it arrives, decoded as UTF-8. Unless the command exits
    /// with status zero, this throws <see cref="SshExitException"/> after the last line: for another status, a signal, or a channel
    /// that closed with neither, when the result is unknown. The exception's result holds no
    /// standard output and at most the first 64 KiB of standard error. Stopping the enumeration early closes the channel and
    /// raises nothing. Cancelling also sends the program signal <c>TERM</c> first, as for <see cref="RunAsync"/>. A lost connection
    /// throws. On a connection made from <c>ssh_config</c>, the file is followed as by <see cref="RunAsync"/>.</summary>
    /// <exception cref="SshExitException">The command did not succeed, or did not say whether it did.</exception>
    /// <exception cref="SshOutputLimitException">A line is longer than <see cref="SshLimits.MaxBufferedBytes"/>.</exception>
    public async IAsyncEnumerable<string> RunLinesAsync(string command, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await using SshSession session = await StartConfiguredAsync(command, LinesErrorBytes, cancellationToken).ConfigureAwait(false);
        SshExit exit;
        bool exited = false;
        try
        {
            await session.StandardInput.DisposeAsync().ConfigureAwait(false);
            await foreach (string line in ReadLinesAsync(session.StandardOutput, _settings.Limits.MaxBufferedBytes, cancellationToken).ConfigureAwait(false))
            {
                yield return line;
            }

            exit = await session.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            exited = true;
        }
        finally
        {
            // Only for a cancelled token: leaving the loop early closes the channel, as before.
            if (!exited && cancellationToken.IsCancellationRequested)
            {
                await ClientSession.TerminateAsync(session, _settings.TimeProvider).ConfigureAwait(false);
            }
        }

        if (exit.Status != 0 || exit.Signal is not null)
        {
            using var error = new MemoryStream();
            await session.StandardError.CopyToAsync(error, cancellationToken).ConfigureAwait(false);
            throw new SshExitException(new SshResult(exit.Status, exit.Signal, default, error.ToArray()));
        }
    }

    /// <summary>Starts a command with streams. The text is sent as UTF-8 exactly as given; refusal raises
    /// <see cref="SshRequestRefusedException"/>.</summary>
    public Task<SshSession> ExecuteAsync(string command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        return ExecuteAsync(new SshCommand(command), cancellationToken);
    }

    /// <summary>Starts a command with its environment requests and standard error handling.</summary>
    public Task<SshSession> ExecuteAsync(SshCommand command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        return ExecuteAsync(command, command.ForwardAgentSocket ?? _settings.ForwardAgentSocket, cancellationToken);
    }

    private async Task<SshSession> ExecuteAsync(SshCommand command, string? agentSocket, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (command.StandardErrorBufferLimit is { } limit)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(limit, nameof(command));
        }

        return await ClientSession.StartAsync(_driver, new ExecRequest(command.Command), command.Terminal, WithSessionEnvironment(command.Environment),
            command.StandardErrorBufferLimit, _settings.Limits.MaxPendingRequests, cancellationToken,
            AgentFor(agentSocket), X11For(command.CopiesFiles ? null : command.X11 ?? _settings.X11)).ConfigureAwait(false);
    }

    // The connection's variables, then those of this session, which win.
    private Dictionary<string, string> WithSessionEnvironment(IReadOnlyDictionary<string, string> own)
    {
        var all = new Dictionary<string, string>(_settings.Environment, StringComparer.Ordinal);
        foreach ((string name, string value) in own)
        {
            all[name] = value;
        }

        return all;
    }

    /// <summary>Starts the user's shell on the server.</summary>
    /// <param name="terminal">The pseudo-terminal to run it on, or null for plain streams.</param>
    /// <param name="environment">Variables to ask for; refusals are reported in <see cref="SshSession.RefusedEnvironment"/>.</param>
    /// <param name="cancellationToken">Cancels the start.</param>
    /// <exception cref="SshRequestRefusedException">The server refused the terminal (<c>pty-req</c>) or the shell.</exception>
    public Task<SshSession> OpenShellAsync(PtyRequest? terminal = null, IReadOnlyDictionary<string, string>? environment = null,
        CancellationToken cancellationToken = default) =>
        StartShellAsync(_settings.ForwardAgentSocket, _settings.X11, terminal, environment, cancellationToken);

    /// <summary>The same with an ssh-agent lent to the shell (<c>ssh -A</c>); see <see cref="SshCommand.ForwardAgentSocket"/> for
    /// what the server can do with it.</summary>
    /// <exception cref="InvalidOperationException">The connection already forwards another agent.</exception>
    [UnsupportedOSPlatform("browser")]
    public Task<SshSession> OpenShellWithAgentAsync(string agentSocket, PtyRequest? terminal = null,
        IReadOnlyDictionary<string, string>? environment = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(agentSocket);
        return StartShellAsync(agentSocket, _settings.X11, terminal, environment, cancellationToken);
    }

    /// <summary>The same as <see cref="OpenShellAsync"/> with an X display lent to the shell (<c>ssh -Y</c>); see
    /// <see cref="SshX11Forwarding"/> for what the server can do with it.</summary>
    public Task<SshSession> OpenShellWithX11Async(SshX11Forwarding x11, PtyRequest? terminal = null,
        IReadOnlyDictionary<string, string>? environment = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(x11);
        return StartShellAsync(_settings.ForwardAgentSocket, x11, terminal, environment, cancellationToken);
    }

    private async Task<SshSession> StartShellAsync(string? agentSocket, SshX11Forwarding? x11, PtyRequest? terminal,
        IReadOnlyDictionary<string, string>? environment, CancellationToken cancellationToken) =>
        await ClientSession.StartAsync(_driver, new ShellRequest(), terminal,
            environment is null ? _settings.Environment : WithSessionEnvironment(environment),
            errorBufferLimit: null, _settings.Limits.MaxPendingRequests, cancellationToken, AgentFor(agentSocket), X11For(x11)).ConfigureAwait(false);

    private (X11Forwarding, SshX11Forwarding)? X11For(SshX11Forwarding? x11) => x11 is null ? null : (_handler.X11, x11);

    private AgentForwarding? AgentFor(string? socket)
    {
        if (socket is null)
        {
            return null;
        }

        _handler.Agent.Attach(socket);
        return _handler.Agent;
    }

    /// <summary>Runs the user's shell on this process's console, as <c>ssh host</c> does, and returns its exit status.</summary>
    /// <remarks>When standard input is a terminal the shell gets a pseudo-terminal like it, and the console is in raw mode until
    /// the call ends, however it ends. Otherwise the shell reads standard input to its end over plain streams. A server that
    /// refuses the pseudo-terminal gets a warning on standard error and a shell without one. All output received is written before
    /// the status is returned.
    /// <para>On a connection made from <c>ssh_config</c>, <c>RemoteCommand</c>, <c>RequestTTY</c> and <c>StdinNull</c> (or
    /// <c>ForkAfterAuthentication</c>, of which a library can only do that) apply as under <c>ssh host</c>.</para></remarks>
    /// <returns>The shell's exit status, or 255 when it ended by a signal or the server reported no status.</returns>
    /// <exception cref="SshConfigurationException">The configuration says <c>SessionType none</c> or <c>subsystem</c>.</exception>
    /// <exception cref="SshDisconnectedException">The connection was lost.</exception>
    /// <exception cref="IOException">Writing this process's output failed.</exception>
    /// <exception cref="PlatformNotSupportedException">There is no console: browsers and mobile systems.</exception>
    [UnsupportedOSPlatform("browser")]
    public async Task<int> ShellAsync(CancellationToken cancellationToken = default)
    {
        using var console = Terminal.SshConsole.Open();
        return await ShellAsync(console, cancellationToken).ConfigureAwait(false);
    }

    [UnsupportedOSPlatform("browser")]
    internal Task<int> ShellAsync(Terminal.SshConsole console, CancellationToken cancellationToken)
    {
        if (_settings.SessionDefaults is not { } defaults)
        {
            return ClientShell.RunAsync(this, console, cancellationToken);
        }

        defaults.Require(command: null);
        console.ReadsInput &= !defaults.StdinNull;
        SshCommand? command = defaults.RemoteCommand is { } remote ? new SshCommand(remote) : null;

        // ssh(1) -t and -T: a shell gets a terminal when standard input is one, a command only when asked, and "force" asks even
        // without one.
        bool wanted = defaults.RequestTty switch
        {
            "no" => false,
            "force" => true,
            "yes" => console.IsInputTerminal,
            _ => console.IsInputTerminal && command is null,
        };
        PtyRequest? terminal = wanted
            ? console.CreatePtyRequest() ?? new PtyRequest(defaults.Terminal, 80, 24, 0, 0, ReadOnlyMemory<byte>.Empty)
            : null;
        return ClientShell.RunAsync(this, console, command, terminal, cancellationToken);
    }

    /// <summary>Starts a named subsystem, for example <c>sftp</c>; refusal raises <see cref="SshRequestRefusedException"/>.</summary>
    public async Task<SshSession> OpenSubsystemAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return await ClientSession.StartAsync(_driver, new SubsystemRequest(name), terminal: null, _settings.Environment,
            errorBufferLimit: null, _settings.Limits.MaxPendingRequests, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Opens a TCP connection from the server to <paramref name="host"/> (<c>direct-tcpip</c>). The server resolves the
    /// name. Disposing the stream closes the connection.</summary>
    /// <param name="host">A name or address, as the server understands it.</param>
    /// <param name="port">1 to 65535.</param>
    /// <param name="cancellationToken">Gives up waiting; a connection the server still makes is closed. There is no other time
    /// limit on the server's answer.</param>
    /// <exception cref="SshChannelOpenException">The server refused: its policy does not allow it, or it could not connect.</exception>
    /// <exception cref="SshDisconnectedException">The connection was lost.</exception>
    public Task<SshTunnelStream> OpenTcpAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        HostAddress.Check(host);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        return SshTunnelStream.OpenAsync(_driver, new DirectTcpipOpenData(host, (uint)port, "127.0.0.1", 0), cancellationToken);
    }

    /// <summary>Opens a connection from the server to a Unix socket on the server
    /// (<c>direct-streamlocal@openssh.com</c>).</summary>
    /// <exception cref="SshChannelOpenException">The server refused: its policy does not allow it, or it could not connect.</exception>
    /// <exception cref="SshDisconnectedException">The connection was lost.</exception>
    public Task<SshTunnelStream> OpenUnixSocketAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        HostAddress.CheckPath(path);
        return SshTunnelStream.OpenAsync(_driver, new DirectStreamLocalOpenData(path, string.Empty, 0), cancellationToken);
    }

    /// <summary>Listens here and forwards each connection to <paramref name="host"/> as seen from the server
    /// (<c>ssh -L</c>).</summary>
    /// <remarks>
    /// <para><paramref name="listen"/> is an <see cref="IPEndPoint"/> or a <see cref="UnixDomainSocketEndPoint"/>. Listen on a
    /// loopback address unless others are to use the forward: it asks for no credentials. A Unix socket is made with mode 0600 and
    /// must not exist (<see cref="SshClientSettings.StreamLocalBindMask"/>,
    /// <see cref="SshClientSettings.StreamLocalBindUnlink"/>).</para>
    /// <para>A connection the server refuses or cannot make is reset; the forward goes on. At most
    /// <see cref="SshLimits.MaxChannels"/> connections are served at once, and the server has
    /// <see cref="SshClientSettings.ConnectTimeout"/> to answer each.</para>
    /// </remarks>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    [UnsupportedOSPlatform("browser")]
    public Task<SshForward> ForwardLocalAsync(EndPoint listen, string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        HostAddress.Check(host);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        return Listen(listen, socket =>
        {
            (string address, uint from) = ListenerForward.Originator(socket);
            return new DirectTcpipOpenData(host, (uint)port, address, from);
        }, cancellationToken);
    }

    /// <summary>The same to a Unix socket of the server.</summary>
    [UnsupportedOSPlatform("browser")]
    public Task<SshForward> ForwardLocalAsync(EndPoint listen, string remoteSocketPath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(remoteSocketPath);
        HostAddress.CheckPath(remoteSocketPath);
        return Listen(listen, _ => new DirectStreamLocalOpenData(remoteSocketPath, string.Empty, 0), cancellationToken);
    }

    /// <summary>Listens here as a SOCKS 4, 4a and 5 proxy that connects through the server (<c>ssh -D</c>). Names are resolved by
    /// the server.</summary>
    /// <remarks>The proxy asks for no credentials, so listen on a loopback address unless others are to use it. Only CONNECT is
    /// served. A client has <see cref="SshClientSettings.ConnectTimeout"/> to complete its request. Otherwise as
    /// <see cref="ForwardLocalAsync(EndPoint, string, int, CancellationToken)"/>.</remarks>
    [UnsupportedOSPlatform("browser")]
    public Task<SshForward> ForwardDynamicAsync(EndPoint listen, CancellationToken cancellationToken = default) =>
        Listen(listen, destination: null, cancellationToken);

    /// <summary>Asks the server to listen and forwards each connection to <paramref name="host"/> as seen from here
    /// (<c>ssh -R</c>).</summary>
    /// <param name="bindAddress">Where the server listens: <c>localhost</c> for its loopback addresses, empty or <c>*</c> for all.
    /// The server's configuration may narrow it (<c>GatewayPorts</c>).</param>
    /// <param name="bindPort">Zero lets the server choose; <see cref="SshForward.BoundPort"/> says which.</param>
    /// <param name="host">The destination, resolved here.</param>
    /// <param name="port">The destination's port.</param>
    /// <param name="cancellationToken">Gives up waiting for the server; a forward it still grants is cancelled.</param>
    /// <remarks>The server can open connections only to destinations asked for in this way. A destination that cannot be reached
    /// refuses that one connection. At most <see cref="SshLimits.MaxChannels"/> connections are served at once.</remarks>
    /// <exception cref="SshRequestRefusedException">The server refused to listen.</exception>
    [UnsupportedOSPlatform("browser")]
    public Task<SshForward> ForwardRemoteAsync(string bindAddress, int bindPort, string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        HostAddress.Check(host);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        EndPoint destination = IPAddress.TryParse(host, out IPAddress? ip) ? new IPEndPoint(ip, port) : new DnsEndPoint(host, port);
        return ForwardRemoteAsync(bindAddress, bindPort, destination, cancellationToken);
    }

    /// <summary>The same to a destination given as an end point, a <see cref="UnixDomainSocketEndPoint"/> included.</summary>
    [UnsupportedOSPlatform("browser")]
    public Task<SshForward> ForwardRemoteAsync(string bindAddress, int bindPort, EndPoint destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bindAddress);
        HostAddress.Check(bindAddress);
        if (destination is DnsEndPoint named)
        {
            HostAddress.Check(named.Host);
        }

        ArgumentNullException.ThrowIfNull(bindAddress);
        ArgumentOutOfRangeException.ThrowIfNegative(bindPort);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bindPort, 65535);
        return RemoteAsync(bindAddress == "*" ? string.Empty : bindAddress, (uint)bindPort, unix: false, destination, cancellationToken);
    }

    /// <summary>Asks the server to listen and serves each connection as a SOCKS 4, 4a and 5 proxy that connects from here
    /// (<c>ssh -R</c> with no destination). Names are resolved here.</summary>
    /// <param name="bindAddress">As <see cref="ForwardRemoteAsync(string, int, string, int, CancellationToken)"/>.</param>
    /// <param name="bindPort">Zero lets the server choose; <see cref="SshForward.BoundPort"/> says which.</param>
    /// <param name="permittedDestinations">Where the proxy may connect, as <c>PermitRemoteOpen</c>: <c>host:port</c> entries, an
    /// IPv6 address in brackets, <c>*</c> for any host or any port. Names are compared as the SOCKS client sends them, before any
    /// lookup. Null allows everywhere; an empty list nowhere.</param>
    /// <param name="cancellationToken">Gives up waiting for the server; a forward it still grants is cancelled.</param>
    /// <remarks><b>Anyone who can connect to the server's port can reach what this machine can reach</b>: the proxy asks for no
    /// credentials. Keep the port on the server's loopback or name the destinations. Only CONNECT is served. A SOCKS client has
    /// <see cref="SshClientSettings.ConnectTimeout"/> to complete its request. At most <see cref="SshLimits.MaxChannels"/>
    /// connections are served at once.</remarks>
    /// <exception cref="ArgumentException">An entry is not a host and a port.</exception>
    /// <exception cref="SshRequestRefusedException">The server refused to listen.</exception>
    [UnsupportedOSPlatform("browser")]
    public async Task<SshForward> ForwardRemoteDynamicAsync(
        string bindAddress, int bindPort, IReadOnlyList<string>? permittedDestinations = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bindAddress);
        HostAddress.Check(bindAddress);
        ArgumentOutOfRangeException.ThrowIfNegative(bindPort);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bindPort, 65535);
        foreach (string entry in permittedDestinations ?? [])
        {
            int colon = entry?.LastIndexOf(':') ?? -1;
            if (colon <= 0 || (entry![(colon + 1)..] is var port && port != "*" && !ushort.TryParse(port, out _)))
            {
                throw new ArgumentException($"\"{entry}\" is not a host and a port.", nameof(permittedDestinations));
            }
        }

        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("A browser has no sockets to connect with.");
        }

        var forward = new RemoteForward(
            _forwards, _driver, _settings, bindAddress == "*" ? string.Empty : bindAddress, (uint)bindPort, unix: false,
            destination: null, _run, permittedDestinations is null ? null : [.. permittedDestinations]);
        await forward.StartAsync(cancellationToken).ConfigureAwait(false);
        return forward;
    }

    /// <summary>Asks the server to listen on a Unix socket of its own and forwards each connection to
    /// <paramref name="destination"/> here.</summary>
    /// <exception cref="SshRequestRefusedException">The server refused to listen.</exception>
    [UnsupportedOSPlatform("browser")]
    public Task<SshForward> ForwardRemoteAsync(string remoteSocketPath, EndPoint destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(remoteSocketPath);
        HostAddress.CheckPath(remoteSocketPath);
        if (destination is DnsEndPoint named)
        {
            HostAddress.Check(named.Host);
        }

        ArgumentException.ThrowIfNullOrEmpty(remoteSocketPath);

        // A path too long for a socket address fails here rather than when it is reported.
        _ = new UnixDomainSocketEndPoint(remoteSocketPath);
        return RemoteAsync(remoteSocketPath, 0, unix: true, destination, cancellationToken);
    }

    private async Task<SshForward> Listen(EndPoint listen, Func<Socket, ChannelOpenData>? destination, CancellationToken cancellationToken)
    {
        // Nothing to ask of the engine: this throws what any use of a dead connection throws.
        await _driver.InvokeCoreAsync(static _ => true, cancellationToken).ConfigureAwait(false);
        return ListenerForward.Start(_driver, _settings, listen, destination, _run);
    }

    private async Task<SshForward> RemoteAsync(
        string listen, uint port, bool unix, EndPoint destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination is not (IPEndPoint or DnsEndPoint or UnixDomainSocketEndPoint))
        {
            throw new ArgumentException("Forward to an IPEndPoint, DnsEndPoint or UnixDomainSocketEndPoint.", nameof(destination));
        }

        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException("A browser has no sockets to forward to.");
        }

        var forward = new RemoteForward(_forwards, _driver, _settings, listen, port, unix, destination, _run);
        await forward.StartAsync(cancellationToken).ConfigureAwait(false);
        return forward;
    }

    /// <summary>Disconnects and releases the transport. Open sessions fail with <see cref="SshDisconnectedException"/>.</summary>
    public async ValueTask DisposeAsync()
    {
        // A host key update under way gets a moment: a short command would otherwise leave before it is written.
        await _handler.HostKeyUpdate.WaitAsync(HostKeyUpdateGrace, _settings.TimeProvider).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _driver.DisposeAsync().ConfigureAwait(false);
        await _run.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _jumpsClosed.ConfigureAwait(false);
    }

    /// <summary>For tests that play the server's part.</summary>
    internal SshDriver Driver => _driver;

    /// <summary>True once nothing more can be asked of the connection.</summary>
    internal bool IsClosed => _driver.IsClosed;

    /// <summary>Takes ownership of the connections this one runs through, first hop first: they are closed, last hop first, when
    /// this one ends.</summary>
    internal void OwnJumps(IReadOnlyList<SshConnection> jumps) => _jumpsClosed = CloseJumpsAsync(_run, jumps);

    private static async Task CloseJumpsAsync(Task run, IReadOnlyList<SshConnection> jumps)
    {
        await run.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        for (int i = jumps.Count - 1; i >= 0; i--)
        {
            await jumps[i].DisposeAsync().ConfigureAwait(false);
        }
    }


    internal static void Validate(SshClientSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentException.ThrowIfNullOrEmpty(settings.Host, nameof(settings));
        ArgumentException.ThrowIfNullOrEmpty(settings.UserName, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.Port, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(settings.Port, 65535, nameof(settings));
        ArgumentNullException.ThrowIfNull(settings.HostKeyVerifier, nameof(settings));
    }

    /// <summary>The offer for this host: the kinds of host key already trusted come first, so a server with several keys does not
    /// look changed.</summary>
    internal static Algorithms.SshAlgorithmPreferences OfferFor(SshClientSettings settings) => settings.Algorithms with
    {
        HostKey = SshHostKeyVerifiers.OrderHostKeyAlgorithms(settings.HostKeyVerifier, settings.Host, settings.Port, settings.Algorithms.HostKey),
    };

    internal static async Task<Stream> OpenTransportAsync(SshClientSettings settings, CancellationToken cancellationToken)
    {
        using var deadline = new CancellationTokenSource(settings.ConnectTimeout, settings.TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        try
        {
            if (settings.OpenTransport is { } open)
            {
                return await open(linked.Token).ConfigureAwait(false);
            }

            if (OperatingSystem.IsBrowser())
            {
                throw new PlatformNotSupportedException("A browser has no TCP sockets; set SshClientSettings.OpenTransport, for example to a WebSocket stream.");
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(settings.Host, settings.Port, linked.Token).ConfigureAwait(false);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

            return new NetworkStream(socket, ownsSocket: true);
        }
        catch (OperationCanceledException ex) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"Connecting to {settings.Host}:{settings.Port} took longer than ConnectTimeout ({settings.ConnectTimeout}).", ex);
        }
    }

    private static async Task<ReadOnlyMemory<byte>> CollectAsync(Stream stream, OutputBudget budget, CancellationTokenSource stop)
    {
        var collected = new ArrayBufferWriter<byte>();
        try
        {
            while (true)
            {
                // An empty read waits for data, so an idle stream holds no buffer.
                await stream.ReadAsync(Memory<byte>.Empty, stop.Token).ConfigureAwait(false);
                // The empty read above also returns at the end, so a stream that says nothing must not cost a full block.
                Memory<byte> room = collected.GetMemory(collected.WrittenCount == 0 ? 256 : 4096);
                int count = await stream.ReadAsync(room, stop.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    return collected.WrittenMemory;
                }

                budget.Take(count);
                collected.Advance(count);
            }
        }
        catch
        {
            await stop.CancelAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async IAsyncEnumerable<string> ReadLinesAsync(Stream stream, int maxLineBytes, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[16 * 1024];
        var partial = new ArrayBufferWriter<byte>();
        while (true)
        {
            int count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            int start = 0;
            while (start < count)
            {
                int length = buffer.AsSpan(start, count - start).IndexOf((byte)'\n');
                int take = length < 0 ? count - start : length;
                if (partial.WrittenCount + (long)take > maxLineBytes)
                {
                    throw new SshOutputLimitException(maxLineBytes);
                }

                partial.Write(buffer.AsSpan(start, take));
                start += take;
                if (length >= 0)
                {
                    start++;
                    yield return Line(partial);
                }
            }

            if (count == 0)
            {
                if (partial.WrittenCount > 0)
                {
                    yield return Line(partial);
                }

                yield break;
            }
        }

        static string Line(ArrayBufferWriter<byte> bytes)
        {
            ReadOnlySpan<byte> line = bytes.WrittenSpan;
            if (line is [.., (byte)'\r'])
            {
                line = line[..^1];
            }

            string text = Encoding.UTF8.GetString(line);
            bytes.ResetWrittenCount();
            return text;
        }
    }

    private sealed class OutputBudget(long limit)
    {
        private long _used;

        public void Take(int count)
        {
            if (Interlocked.Add(ref _used, count) > limit)
            {
                throw new SshOutputLimitException(limit);
            }
        }
    }
}
