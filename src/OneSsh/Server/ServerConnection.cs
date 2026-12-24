using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

/// <summary>One server connection: answers the engine's questions through the three stages and runs the session handlers. The
/// runtime calls <see cref="HandleAsync"/> one event at a time; handlers run beside it.</summary>
internal sealed partial class ServerConnection : ISshEventHandler
{
    private static readonly TimeSpan GraceMargin = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LongestGrace = TimeSpan.FromDays(24);

    // How long a drain waits for the client to close the channel of a program that has ended.
    private static readonly TimeSpan CloseWait = TimeSpan.FromSeconds(10);

    private readonly SshServerState _state;
    private readonly SshServerState.Admission _admission;
    private readonly EndPoint? _remoteEndPoint;
    private readonly string _id = NewId();
    private readonly ServerAuthentication _authentication;
    private (SshPublicKey Key, SshCertificate? Certificate)? _signing;
    private SshTransportInfo? _transport;
    private string _peerIdentification = "";

    // Guards the sessions, the handler tasks and the drain state, which handler tasks and the listener touch too.
    private readonly Lock _lock = new();
    private readonly Dictionary<uint, Session> _sessions = [];
    private readonly HashSet<Task> _handlers = [];
    private int _running;
    private bool _draining;
    private bool _closed;

    // Cancelled by a drain, which has nothing to wait for in a connection the application has not admitted yet.
    private CancellationTokenSource? _arrival;

    private SshDriver? _driver;
    private SshPrincipal? _principal;
    private SshSessionPolicy? _policy;
    private string _userName = "";
    private bool _authenticated;
    private CancellationTokenSource? _grace;
    private CancellationTokenSource? _backstop;

    public ServerConnection(SshServerState state, SshServerState.Admission admission, EndPoint? remoteEndPoint)
    {
        _state = state;
        _admission = admission;
        _remoteEndPoint = remoteEndPoint;
        _authentication = new ServerAuthentication(state, _id, remoteEndPoint);
    }

    public string Id => _id;

    public static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

    /// <summary>The address the client connected to, when the transport is a socket.</summary>
    public EndPoint? LocalEndPoint { get; init; }

    /// <summary>Completes when every handler started so far has returned.</summary>
    public Task Handlers
    {
        get
        {
            lock (_lock)
            {
                return Task.WhenAll(_handlers);
            }
        }
    }

    /// <summary>Completes, once <c>RunAsync</c> has returned, when the handlers have returned and the principals' state objects are
    /// disposed.</summary>
    public Task Released { get; private set; } = Task.CompletedTask;

    /// <summary>Serves the connection until it closes. The transport is disposed with it.</summary>
    public Task RunAsync(Stream transport, CancellationToken cancellationToken) => RunAsync(CreateEngine, transport, cancellationToken);

    /// <summary>The same over an engine the caller made, which tests script.</summary>
    internal Task RunAsync(IProtocolEngine engine, Stream transport, CancellationToken cancellationToken) =>
        RunAsync(_ => engine, transport, cancellationToken);

    /// <summary><paramref name="createEngine"/> is given what is left of the grace time once the connection is admitted.</summary>
    internal async Task RunAsync(Func<TimeSpan, IProtocolEngine> createEngine, Stream transport, CancellationToken cancellationToken)
    {
        // A timer takes some 49 days at most, and the margin below is added to this.
        TimeSpan grace = _state.Settings.Limits.AuthenticationTimeout;
        grace = grace > LongestGrace ? LongestGrace : grace;
        bool limited = grace > TimeSpan.Zero;
        long arrived = _state.Time.GetTimestamp();

        // The engine enforces the grace time. These bound the application's callbacks still running when it ends, and a transport
        // the engine cannot close because the peer reads nothing.
        using var graceSource = limited ? new CancellationTokenSource(grace, _state.Time) : new CancellationTokenSource();
        using var backstop = limited ? new CancellationTokenSource(grace + GraceMargin, _state.Time) : new CancellationTokenSource();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, backstop.Token);
        using var arrival = new CancellationTokenSource();
        _grace = graceSource;
        _backstop = backstop;
        lock (_lock)
        {
            _arrival = arrival;
        }

        IDisposable? admitted = null;
        bool driven = false;
        try
        {
            if (_state.Settings.AdmitConnection is { } admit)
            {
                admitted = await AdmitAsync(admit, graceSource.Token, arrival.Token, cancellationToken).ConfigureAwait(false);
                if (admitted is null)
                {
                    return;
                }
            }

            TimeSpan left = grace;
            if (limited)
            {
                left -= _state.Time.GetElapsedTime(arrived);
                if (left <= TimeSpan.Zero)
                {
                    Refuse("connection", "the grace time for authentication expired");
                    return;
                }
            }

            using IProtocolEngine engine = createEngine(left);
            await using var driver = new SshDriver(engine, transport, this, _state.Time, _state.Settings.Limits);
            driven = true;
            bool draining;
            lock (_lock)
            {
                _driver = driver;
                draining = _draining;
            }

            if (!draining)
            {
                await driver.RunAsync(linked.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            if (!_authenticated && backstop.IsCancellationRequested)
            {
                Refuse("connection", "the grace time for authentication expired");
            }

            // No handler starts from here on, so the ones to wait for are known.
            lock (_lock)
            {
                _closed = true;
                _arrival = null;
            }

            await CancelSessionsAsync().ConfigureAwait(false);

            // The driver has stopped, so no event is using it.
            Dispose();

            // The driver closes the transport; without one it is done here.
            if (!driven)
            {
                await CloseQuietlyAsync(transport).ConfigureAwait(false);
            }

            if (admitted is not null)
            {
                DisposeQuietly(admitted);
            }

            // Not awaited: a handler that ignores its cancellation must not keep the connection, or the listener, from ending.
            Released = ReleaseAsync();
        }
    }

    private IProtocolEngine CreateEngine(TimeSpan authenticationTime)
    {
        SshServerSettings settings = _state.Settings;
        return new EngineAdapter(SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [.. settings.HostKeys.Select(key => new SshHostPublicKey(key.PublicKey, key.Certificate))],
            AuthenticationMethods = [.. settings.Authenticator.Methods.Where(method => method != "none")],
            Banner = settings.Banner,
            Algorithms = settings.Algorithms,
            Limits = settings.Limits with { AuthenticationTimeout = authenticationTime },
        }));
    }

    // Asks the application about a new connection. Null when it is refused, which is audited.
    private async Task<IDisposable?> AdmitAsync(
        Func<SshConnectionInfo, CancellationToken, ValueTask<IDisposable?>> admit,
        CancellationToken grace,
        CancellationToken draining,
        CancellationToken cancellationToken)
    {
        bool stopping;
        lock (_lock)
        {
            stopping = _draining;
        }

        if (stopping)
        {
            Refuse("connection", "the server is stopping");
            return null;
        }

        // Never disposed: a callback that is no longer waited for may still use the token.
        var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, grace, draining);
        CancellationToken token = linked.Token;

        // On its own task, so that one which blocks is bounded like one which waits.
        Task<IDisposable?> call = Task.Run(async () => await admit(new SshConnectionInfo(_id, _remoteEndPoint), token).ConfigureAwait(false), CancellationToken.None);
        try
        {
            IDisposable? admitted = await call.WaitAsync(token).ConfigureAwait(false);
            if (admitted is null)
            {
                Refuse("connection", "refused by the application");
            }

            return admitted;
        }
        catch (Exception e)
        {
            // Whatever it still returns is for a connection that is over.
            _ = call.ContinueWith(
                late =>
                {
                    if (!late.IsCompletedSuccessfully)
                    {
                        _ = late.Exception;
                    }
                    else if (late.Result is { } unused)
                    {
                        DisposeQuietly(unused);
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.None,
                TaskScheduler.Default);
            cancellationToken.ThrowIfCancellationRequested();
            Refuse(
                "connection",
                grace.IsCancellationRequested ? "the grace time for authentication expired"
                    : draining.IsCancellationRequested ? "the server is stopping"
                    : "the application failed to admit it: " + e.GetType().Name);
            return null;
        }
    }

    private static void DisposeQuietly(IDisposable admitted)
    {
        try
        {
            admitted.Dispose();
        }
        catch (Exception)
        {
            // The application's own failure.
        }
    }

    private static async ValueTask CloseQuietlyAsync(Stream transport)
    {
        try
        {
            await transport.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Nothing to do about a transport that fails to close.
        }
    }

    private async Task ReleaseAsync()
    {
        await Handlers.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _authentication.States.CloseAsync().ConfigureAwait(false);
    }

    /// <summary>Takes no new sessions and disconnects once none is running, at once if none is.</summary>
    public void Drain()
    {
        bool idle;
        lock (_lock)
        {
            _draining = true;
        }

        // What is being forwarded goes on until the connection ends; nothing new comes in.
        CloseListeners();

        lock (_lock)
        {
            idle = IsDrained();

            // Under the lock, so the source is not disposed meanwhile; its callbacks run elsewhere.
            _ = _arrival?.CancelAsync();
        }

        if (idle)
        {
            Disconnect();
        }
        else
        {
            BoundDrain();
        }
    }

    // Draining, with no program running and no finished one whose output the client may still be taking: a client that is told to
    // disconnect before it has closed the channel reports a failure. Called under the lock.
    private bool IsDrained() =>
        _draining && _running == 0 && !_sessions.Values.Any(s => s.State.IsStarted && !s.Streams.Completion.IsCompleted);

    // A client that never closes must not hold a drain open for ever.
    private void BoundDrain()
    {
        lock (_lock)
        {
            if (!_draining || _running != 0)
            {
                return;
            }
        }

        _ = Task.Delay(CloseWait, _state.Time).ContinueWith(_ => Disconnect(), TaskScheduler.Default);
    }

    public async ValueTask HandleAsync(SshEvent sshEvent, SshDriver driver, CancellationToken cancellationToken)
    {
        switch (sshEvent)
        {
            case SignatureRequired required:
                await SignAsync(required, driver, cancellationToken).ConfigureAwait(false);
                break;
            case AuthenticationRequested requested:
                await AuthenticateAsync(requested.Attempt, driver, cancellationToken).ConfigureAwait(false);
                break;
            case GssapiTokenReceived received:
                await AcceptGssapiAsync(received, driver, cancellationToken).ConfigureAwait(false);
                break;
            case GssapiMicReceived received:
                await VerifyGssapiAsync(received, driver, cancellationToken).ConfigureAwait(false);
                break;
            case AuthenticationAttemptRefused refused:
                _authentication.Refused(refused);
                break;
            case PolicyRefused refused:
                Refuse(refused.Request, "the policy or the channel's state does not allow it", refused.Target);
                break;
            case PeerIdentified peer:
                _peerIdentification = peer.Identification;
                break;
            case KeyExchangeCompleted exchange:
                KeysExchanged(exchange);
                break;
            case Authenticated authenticated:
                _userName = authenticated.UserName;
                _authenticated = true;
                Dispose();
                _admission.Authenticated();

                // No further attempt follows, so what the others returned will never be used.
                _authentication.States.ReleaseAllBut(_principal?.State);
                _backstop?.CancelAfter(Timeout.InfiniteTimeSpan);
                await AnnounceHostKeysAsync(driver, cancellationToken).ConfigureAwait(false);
                break;
            case ChannelOpenRequested open:
                await OpenAsync(open, driver, cancellationToken).ConfigureAwait(false);
                break;
            case ChannelRequestReceived received:
                await RequestAsync(received, driver, cancellationToken).ConfigureAwait(false);
                break;
            case GlobalRequestReceived { Request: HostKeysProveRequest prove }:
                await ProveHostKeysAsync(prove, driver, cancellationToken).ConfigureAwait(false);
                break;
            case GlobalRequestReceived global:
                await GlobalRequestAsync(global, driver, cancellationToken).ConfigureAwait(false);
                break;
            case ConnectionClosed connectionClosed:
                if (!_authenticated)
                {
                    Refuse("connection", "closed before authentication: " + Describe(connectionClosed.Error));
                }

                await CancelSessionsAsync().ConfigureAwait(false);
                break;
        }
    }

    // The peer's own text is left out: it is untrusted and could hold anything.
    private static string Describe(SshException error) => error switch
    {
        // The core's own timer may fire before the one here has.
        SshDisconnectedException { ByPeer: false, Description: "authentication timed out" } => "the grace time for authentication expired",
        SshDisconnectedException disconnected => (disconnected.ByPeer ? "disconnected by the client, " : "disconnected, ") + disconnected.Reason,
        SshProtocolException protocol => "protocol error, " + protocol.Reason,
        SshNegotiationException negotiation => $"no common {negotiation.Category} algorithm. {negotiation.Fix}".TrimEnd(),
        _ => error.GetType().Name,
    };

    // False when the connection is already gone, which is not this server's fault to report.
    private static async ValueTask<bool> CommandAsync(SshDriver driver, Action<IProtocolEngine> command, CancellationToken cancellationToken)
    {
        try
        {
            return await driver.InvokeCoreAsync(
                engine =>
                {
                    command(engine);
                    return true;
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is SshException or ObjectDisposedException)
        {
            return false;
        }
    }

    // A command on a channel the peer has just closed may find it gone.
    private static async ValueTask<bool> ChannelCommandAsync(SshDriver driver, Action<IProtocolEngine> command, CancellationToken cancellationToken)
    {
        try
        {
            return await CommandAsync(driver, command, cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private void KeysExchanged(KeyExchangeCompleted exchange)
    {
        if (exchange.IsInitial)
        {
            _hostKeyAlgorithm = exchange.Algorithms.HostKey;
        }

        if (_signing is { } signing)
        {
            _transport = new SshTransportInfo(exchange.Algorithms, _peerIdentification, signing.Key, signing.Certificate);
            _state.Audit(new SshKeyExchangeAudit(_state.Time.GetUtcNow(), _id, _remoteEndPoint, _transport, exchange.IsInitial));
        }
    }

    private async ValueTask SignAsync(SignatureRequired required, SshDriver driver, CancellationToken cancellationToken)
    {
        // Which key this exchange uses, and whether its certificate is what was sent.
        foreach (SshHostKey key in _state.Settings.HostKeys)
        {
            bool certified = key.Certificate is { } certificate && required.PublicKeyBlob.Span.SequenceEqual(certificate.Blob.Span);
            if (certified || required.PublicKeyBlob.Span.SequenceEqual(key.PublicKey.Blob.Span))
            {
                _signing = (key.PublicKey, certified ? key.Certificate : null);
                break;
            }
        }

        byte[]? signature = null;
        try
        {
            signature = await HostKeySignature.SignAsync(
                _state.Settings.HostKeys, required.PublicKeyBlob, required.Algorithm, required.Data.ToArray(), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // The key failed; the engine ends the key exchange.
        }

        await CommandAsync(
            driver,
            engine =>
            {
                if (signature is null)
                {
                    engine.FailSignature();
                }
                else
                {
                    engine.ProvideSignature(signature);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask AuthenticateAsync(SshAuthenticationAttempt attempt, SshDriver driver, CancellationToken cancellationToken)
    {
        AuthenticationDecision decision;
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _grace?.Token ?? CancellationToken.None))
        {
            try
            {
                decision = await _authentication.DecideAsync(attempt, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                Refuse("connection", "the grace time for authentication expired");
                await CommandAsync(
                    driver,
                    engine => engine.Disconnect(SshDisconnectReason.ByApplication, "authentication timed out"),
                    cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        _sessionId = attempt.SessionId;
        if (decision.Action == AuthenticationDecision.Kind.Accept)
        {
            _principal = decision.Principal;
            _policy = decision.Policy;
        }

        if (await CommandAsync(driver, decision.Apply, cancellationToken).ConfigureAwait(false)
            && decision.Action == AuthenticationDecision.Kind.Accept)
        {
            _authentication.Granted(decision);
        }
    }

    private async ValueTask OpenAsync(ChannelOpenRequested open, SshDriver driver, CancellationToken cancellationToken)
    {
        uint channel = open.Channel;
        string subject = "channel " + open.Data.ChannelType;
        SshChannelOpenFailureReason reason = SshChannelOpenFailureReason.AdministrativelyProhibited;
        string? refusal = null;
        lock (_lock)
        {
            if (!_authenticated || _policy is null)
            {
                refusal = "not authenticated";
            }
            else if (open.Data is not (SessionOpenData or DirectTcpipOpenData or DirectStreamLocalOpenData))
            {
                refusal = "the channel type is not served";
            }
            else if (!GrantsOpen(open.Data, _policy))
            {
                refusal = "the policy does not grant it";
            }
            else if (_draining)
            {
                refusal = "the server is stopping";
            }
            else if (open.Data is SessionOpenData && _sessions.Values.Count(s => !s.Streams.Completion.IsCompleted) >= _policy.MaxSessions)
            {
                reason = SshChannelOpenFailureReason.ResourceShortage;
                refusal = "too many sessions on this connection";
            }
        }

        if (refusal is not null)
        {
            Refuse(subject, refusal);
            await ChannelCommandAsync(driver, engine => engine.RejectChannel(channel, reason, refusal), cancellationToken).ConfigureAwait(false);
            return;
        }

        if (open.Data is not SessionOpenData)
        {
            OpenDirect(open, driver);
            return;
        }

        // Streams from the start, before this returns, so data that arrives before the exec request is kept for the handler.
        SshChannelStreams? streams = null;
        await ChannelCommandAsync(
            driver,
            engine =>
            {
                engine.AcceptChannel(channel);
                streams = driver.OpenStreams(channel);
            },
            cancellationToken).ConfigureAwait(false);
        if (streams is null)
        {
            return;
        }

        var session = new Session(new ServerSession(_state.Settings, _policy!), streams);
        lock (_lock)
        {
            _sessions[channel] = session;
        }

        // Completes when the channel is closed and faults when the connection is lost: either way the handler is to stop.
        _ = streams.Completion.ContinueWith(
            completion =>
            {
                _ = completion.Exception;
                return CloseSessionAsync(channel, session);
            },
            CancellationToken.None,
            TaskContinuationOptions.None,
            TaskScheduler.Default);
    }

    private async ValueTask RequestAsync(ChannelRequestReceived received, SshDriver driver, CancellationToken cancellationToken)
    {
        uint channel = received.Channel;
        bool wantReply = received.WantReply;
        Session? session;
        lock (_lock)
        {
            _sessions.TryGetValue(channel, out session);
        }

        if (received.Request is AuthAgentRequest && session is not null)
        {
            await OfferAgentAsync(channel, session, wantReply, driver, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (received.Request is X11Request x11 && session is not null)
        {
            await OfferX11Async(channel, session, x11, wantReply, driver, cancellationToken).ConfigureAwait(false);
            return;
        }

        RequestOutcome outcome = session?.State.Handle(received.Request, received.Replaced) ?? default;
        SessionStart? start = outcome.Start;
        string? refusal = outcome.Refusal;
        if (start is not null)
        {
            lock (_lock)
            {
                if (_draining)
                {
                    refusal = "the server is stopping";
                }
                else if (!_state.TryStartSession(_principal!))
                {
                    refusal = "the principal has too many sessions";
                }
                else
                {
                    _running++;
                }
            }

            if (refusal is not null)
            {
                start = null;
            }
        }

        if (refusal is not null)
        {
            Refuse(received.Request.RequestType, refusal);
        }

        if (wantReply)
        {
            bool success = outcome.Success && refusal is null;
            await ChannelCommandAsync(driver, engine => engine.ReplyToChannelRequest(channel, success), cancellationToken).ConfigureAwait(false);
        }
        else if (refusal is not null && session is { State.IsStarted: false }
            && (received.Replaced ?? received.Request) is ShellRequest or ExecRequest)
        {
            // No reply was asked for, so only the close can tell the client. A refused reply closes it by itself.
            await ChannelCommandAsync(driver, engine => engine.CloseChannel(channel), cancellationToken).ConfigureAwait(false);
        }

        if (start is not null)
        {
            Start(session!, start);
        }
    }

    private void Start(Session session, SessionStart start)
    {
        session.State.Started();
        SshPrincipal principal = _principal!;
        string? agentPath;
        (string Display, string AuthorityFile)? x11;
        lock (_lock)
        {
            agentPath = session.Agent?.Key.Address;
            x11 = session.X11Environment;
        }

        ImmutableDictionary<string, string> environment = session.State.Environment(
            start.OriginalCommand, _remoteEndPoint, LocalEndPoint, agentPath, x11, out ImmutableHashSet<string> clientNames);
        var context = new SshSessionContext
        {
            ConnectionId = _id,
            Principal = _principal!,
            UserName = _userName,
            Kind = start.Kind,
            CommandBytes = start.Command,
            OriginalCommandBytes = start.OriginalCommand,
            Subsystem = start.Subsystem,
            Environment = environment,
            ClientVariables = clientNames,
            LocalEndPoint = LocalEndPoint,
            ProcessAudit = (process, exit, ended) => _state.Audit(
                new SshProcessAudit(_state.Time.GetUtcNow(), _id, _remoteEndPoint, principal.WithoutState(), process, ended)
                {
                    ExitStatus = exit?.ExitStatus,
                    Signal = exit?.Signal,
                }),
            Terminal = session.State.Terminal,
            Transport = _transport,
            StandardInput = new SessionStream(session.Streams.Data, input: true, endsOnDispose: false),
            StandardOutput = new SessionStream(session.Streams.Data, input: false, endsOnDispose: true),
            StandardError = new SessionStream(session.Streams.Error, input: false, endsOnDispose: false),
            RemoteEndPoint = _remoteEndPoint,
        };
        session.State.Context = context;
        string? detail = start.Subsystem ?? (start.Command is { } command ? System.Text.Encoding.UTF8.GetString(command.Span) : null);
        AuditSession(context.Principal, start.Kind, detail, null, null);

        // Run off the connection's task, so a slow or blocking handler holds nothing else up.
        lock (_lock)
        {
            // A connection that is over starts nothing: the principal's state is about to be disposed.
            if (_closed)
            {
                _running--;
                _state.EndSession(context.Principal);
                return;
            }

            Track(Task.Run(() => RunHandlerAsync(session, start.Handler, context, detail)));
        }
    }

    private async Task RunHandlerAsync(Session session, SshSessionHandler handler, SshSessionContext context, string? detail)
    {
        CancellationToken cancellation = session.Cancellation.Token;
        int status = 255;
        string? failure = null;
        try
        {
            status = await handler(context, cancellation).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
        }
        catch (Exception e)
        {
            failure = e.GetType().Name;
        }

        _state.EndSession(context.Principal);
        RemoveAgent(session);
        RemoveX11(session);
        ExitSignalRequest? signal = failure is null ? context.ExitSignal : null;
        AuditSession(context.Principal, context.Kind, detail, signal is null ? status : 255, failure, signal?.Signal);

        // RFC 4254 §6.10, then §5.3: the status, end of file, close. Each does nothing on a channel that is already gone, and a
        // handler may have ended its output itself.
        DriverChannel channel = session.Streams.Channel;
        channel.TrySendRequest(signal is null ? new ExitStatusRequest(unchecked((uint)status)) : signal, wantReply: false);
        channel.SendEof();
        channel.Close();

        bool drained;
        lock (_lock)
        {
            _running--;
            drained = IsDrained();
        }

        if (drained)
        {
            Disconnect();
        }
        else
        {
            BoundDrain();
        }
    }

    private void Disconnect()
    {
        SshDriver? driver;
        lock (_lock)
        {
            driver = _driver;
        }

        driver?.Disconnect();
    }

    private async Task CloseSessionAsync(uint channel, Session session)
    {
        bool drained;
        lock (_lock)
        {
            // The number may already belong to a newer channel.
            if (_sessions.GetValueOrDefault(channel) == session)
            {
                _sessions.Remove(channel);
            }

            drained = IsDrained();
        }

        await CancelAsync(session).ConfigureAwait(false);

        // With no program there is no reader: what the client sent ahead of one is dropped.
        if (!session.State.IsStarted)
        {
            session.Streams.Channel.Close();
        }

        if (drained)
        {
            Disconnect();
        }
    }

    // Ends everything the connection started: session handlers, listeners and forwarded connections.
    private async Task CancelSessionsAsync()
    {
        CloseListeners();
        await ForwardStop.CancelAsync().ConfigureAwait(false);

        Session[] sessions;
        lock (_lock)
        {
            sessions = [.. _sessions.Values];
            _sessions.Clear();
        }

        foreach (Session session in sessions)
        {
            await CancelAsync(session).ConfigureAwait(false);
        }
    }

    private async Task CancelAsync(Session session)
    {
        RemoveAgent(session);
        RemoveX11(session);
        try
        {
            await session.Cancellation.CancelAsync().ConfigureAwait(false);
        }
        catch (AggregateException)
        {
            // A handler's cancellation callback threw.
        }
    }

    private void Refuse(string subject, string reason, string? target = null) =>
        _state.Audit(new SshRefusalAudit(_state.Time.GetUtcNow(), _id, _remoteEndPoint, _principal?.Name, subject, reason) { Target = target });

    private void AuditSession(SshPrincipal principal, SshSessionKind kind, string? detail, int? status, string? failure, string? signal = null) =>
        _state.Audit(new SshSessionAudit(_state.Time.GetUtcNow(), _id, _remoteEndPoint, principal.WithoutState(), kind, detail, status)
        {
            FailureType = failure,
            ExitSignal = signal,
        });

    // The token source is never disposed: it holds no timer, and a handler may still be using its token.
    private sealed class Session(ServerSession state, SshChannelStreams streams)
    {
        public ServerSession State { get; } = state;

        public SshChannelStreams Streams { get; } = streams;

        public CancellationTokenSource Cancellation { get; } = new();

        /// <summary>The socket of a forwarded agent. Guarded by the connection's lock.</summary>
        public Listener? Agent { get; set; }

        /// <summary>The display made for the session, and what its process is told. Guarded by the connection's lock.</summary>
        public Listener? X11 { get; set; }

        public (string Display, string AuthorityFile)? X11Environment { get; set; }
    }
}

/// <summary>The host key signature of a key exchange, as an SSH signature blob (RFC 4253 §6.6, RFC 5656 §3.1.2, RFC 8332).</summary>
internal static class HostKeySignature
{
    private const string CertificateSuffix = "-cert-v01@openssh.com";

    /// <summary>Null when no host key has the blob or cannot make that kind of signature.</summary>
    public static async ValueTask<byte[]?> SignAsync(
        ImmutableArray<SshHostKey> keys, ReadOnlyMemory<byte> publicKeyBlob, string algorithm, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        SshHostKey? key = keys.FirstOrDefault(k => k.PublicKey.Blob.Span.SequenceEqual(publicKeyBlob.Span)
            || (k.Certificate is { } certificate && certificate.Blob.Span.SequenceEqual(publicKeyBlob.Span)));
        if (key is null)
        {
            return null;
        }

        string name = algorithm.EndsWith(CertificateSuffix, StringComparison.Ordinal) ? algorithm[..^CertificateSuffix.Length] : algorithm;
        if (name == "ssh-dss" && key.Key is ISshDsaKey dsa)
        {
            return await dsa.SignSshAsync(data, cancellationToken).ConfigureAwait(false);
        }

        SshKeyType type = key.PublicKey.Type;
        SignatureSpec? spec = (type, name) switch
        {
            (SshKeyType.Ed25519, "ssh-ed25519") => SignatureSpec.Ed25519(),
            (SshKeyType.Rsa, "rsa-sha2-512") => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512),
            (SshKeyType.Rsa, "rsa-sha2-256") => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256),
            (SshKeyType.Rsa, "ssh-rsa") => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA1),
            (SshKeyType.EcdsaP256, "ecdsa-sha2-nistp256") => SignatureSpec.Ecdsa(HashAlgorithmName.SHA256, EcdsaSignatureFormat.Rfc4754),
            (SshKeyType.EcdsaP384, "ecdsa-sha2-nistp384") => SignatureSpec.Ecdsa(HashAlgorithmName.SHA384, EcdsaSignatureFormat.Rfc4754),
            (SshKeyType.EcdsaP521, "ecdsa-sha2-nistp521") => SignatureSpec.Ecdsa(HashAlgorithmName.SHA512, EcdsaSignatureFormat.Rfc4754),
            _ => null,
        };
        if (spec is null)
        {
            return null;
        }

        byte[] signature = await key.Key.SignAsync(data, spec, cancellationToken).ConfigureAwait(false);
        using var writer = new SshWriter();
        writer.WriteString(name);
        if (spec.Kind == SignatureKind.Ecdsa)
        {
            using var numbers = new SshWriter();
            numbers.WriteMpint(signature.AsSpan(0, signature.Length / 2));
            numbers.WriteMpint(signature.AsSpan(signature.Length / 2));
            writer.WriteString(numbers.Written);
        }
        else
        {
            writer.WriteString(signature);
        }

        return writer.ToArray();
    }
}
