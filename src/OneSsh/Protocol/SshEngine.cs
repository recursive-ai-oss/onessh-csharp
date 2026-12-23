using System.Linq;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Protocol.Connection;
using RecursiveAI.OneSsh.Protocol.Transport;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>Where a connection is.</summary>
public enum SshEnginePhase
{
    /// <summary>Not started.</summary>
    Initial,

    /// <summary>Exchanging identification strings.</summary>
    Identification,

    /// <summary>The first key exchange.</summary>
    KeyExchange,

    /// <summary>User authentication. Rekeys do not leave this or the next phase.</summary>
    Authentication,

    /// <summary>Authenticated; channels and requests flow.</summary>
    Connection,

    /// <summary>Closed. Only <see cref="SshEngine.Output"/> may still need flushing.</summary>
    Closed,
}

/// <summary>
/// The SSH protocol as a state machine without I/O: transport, authentication and connection layers for either role. The caller
/// feeds it the bytes received and the current time, and takes from it the bytes to send, typed events and the next deadline.
/// It opens no sockets, starts no tasks or timers and reads no clock.
/// </summary>
/// <remarks>
/// <para>Time is a <see cref="TimeSpan"/> measured from any fixed origin the caller chooses; it must never go backwards. Commands
/// act at the time of the latest <see cref="Start"/>, <see cref="Receive"/> or <see cref="Advance"/>.</para>
/// <para>Not thread safe: one caller at a time.</para>
/// <para>Protocol failures do not throw out of <see cref="Receive"/> or <see cref="Advance"/>: the engine queues SSH_MSG_DISCONNECT,
/// closes and raises <see cref="ConnectionClosed"/> with the typed error. Commands throw <see cref="InvalidOperationException"/> when
/// they do not fit the state, for example an answer to no pending question.</para>
/// </remarks>
public sealed partial class SshEngine : ITransportHost, IDisposable
{
    private readonly Queue<SshEvent> _events = new();

    // The most of the peer's data turned into events before they are read, and what each packet counts for besides its bytes.
    private const int MaxEventBytes = 256 * 1024;
    private const int EventOverhead = 128;

    private long _eventBytes;

    // The data event last handed out, whose buffer is free again at the next read.
    private ChannelDataReceived? _lent;
    private readonly TransportLayer _transport;
    private readonly AuthenticationLayer _authentication;
    private readonly ConnectionLayer _connection;
    private readonly SshLimits _limits;

    private SshEngine(SshRole role, SshEngineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Role = role;
        _limits = options.Limits;
        _transport = new TransportLayer(this, options);
        _authentication = new AuthenticationLayer(this, options);
        _connection = new ConnectionLayer(this, options);
    }

    /// <summary>Which end this is.</summary>
    public SshRole Role { get; }

    /// <summary>Where the connection is.</summary>
    public SshEnginePhase Phase { get; private set; }

    /// <summary>True while a question is pending: further input is buffered, not processed, so the caller should stop reading.</summary>
    public bool IsInputPaused { get; private set; }

    /// <summary>The time by which <see cref="Advance"/> must be called even if nothing arrives (rekey, keepalive, authentication
    /// timeout), or null. It may change after any call.</summary>
    public TimeSpan? NextDeadline => Phase == SshEnginePhase.Closed
        ? null
        : Earliest(_transport.NextDeadline, Earliest(_authentication.NextDeadline, _connection.NextDeadline));

    /// <summary>Bytes waiting to be written to the peer. Valid until the next call on the engine.</summary>
    public ReadOnlyMemory<byte> Output => _transport.Output;

    private TimeSpan Now { get; set; }

    /// <summary>Makes a client engine.</summary>
    public static SshEngine CreateClient(SshClientEngineOptions options) => new(SshRole.Client, options);

    /// <summary>Makes a server engine.</summary>
    public static SshEngine CreateServer(SshServerEngineOptions options) => new(SshRole.Server, options);

    /// <summary>Starts the connection: queues the identification string.</summary>
    public void Start(TimeSpan now)
    {
        if (Phase != SshEnginePhase.Initial)
        {
            throw new InvalidOperationException("The engine has already started.");
        }

        Now = now;
        Phase = SshEnginePhase.Identification;
        _transport.Start();
    }

    /// <summary>Takes bytes from the peer. The span is copied; read events afterwards. An empty span processes input left buffered
    /// by a pause.</summary>
    public void Receive(ReadOnlySpan<byte> data, TimeSpan now)
    {
        Now = now;
        if (Phase != SshEnginePhase.Closed)
        {
            _transport.ReceiveBytes(data);
        }
    }

    /// <summary>Tells the engine the peer closed its side of the transport.</summary>
    public void ReceiveEndOfStream(TimeSpan now)
    {
        Now = now;
        if (Phase != SshEnginePhase.Closed)
        {
            _transport.ReceiveEndOfStream();
        }
    }

    /// <summary>Runs whatever is due at <paramref name="now"/>.</summary>
    public void Advance(TimeSpan now)
    {
        Now = now;
        if (Phase != SshEnginePhase.Closed)
        {
            _transport.Advance();
            _authentication.Advance();
            _connection.Advance();
        }
    }

    /// <summary>Removes <paramref name="count"/> written bytes from the front of <see cref="Output"/>.</summary>
    public void ConsumeOutput(int count) => _transport.ConsumeOutput(count);

    /// <summary>Takes the next event. At most about 256 KiB of the peer\'s data waits as events: once that has been read, this
    /// takes up the input still buffered, so <see cref="Output"/> and <see cref="NextDeadline"/> are to be looked at again when it
    /// returns false.</summary>
    public bool TryReadEvent([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out SshEvent? sshEvent)
    {
        if (_lent is { } done)
        {
            _lent = null;
            _connection.Recycle(done);
        }

        if (_events.Count == 0)
        {
            // Input left waiting for the queue to be read is taken up again.
            bool held = _eventBytes > MaxEventBytes;
            _eventBytes = 0;
            if (held)
            {
                Receive([], Now);
            }
        }

        if (!_events.TryDequeue(out sshEvent))
        {
            return false;
        }

        _lent = sshEvent as ChannelDataReceived;
        return true;
    }

    /// <summary>Zeroes keys and buffers.</summary>
    public void Dispose()
    {
        Phase = SshEnginePhase.Closed;
        _transport.Dispose();
        _authentication.Dispose();
        _connection.Dispose();
        foreach (SshEvent unread in _lent is null ? _events : _events.Append(_lent))
        {
            if (unread is ChannelDataReceived data)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(data.Buffer);
            }
        }

        _events.Clear();
        _lent = null;
    }

    internal bool HoldsKeyMaterial => _transport.HoldsKeyMaterial;

    SshLimits ILayerHost.Limits => _limits;

    TimeSpan ILayerHost.Now => Now;

    ReadOnlyMemory<byte> ILayerHost.SessionId => _transport.SessionId;

    ReadOnlyMemory<byte> ILayerHost.ServerHostKey => _transport.ServerHostKey;

    string ILayerHost.PeerIdentification => _transport.PeerIdentification;

    IReadOnlyList<string> ILayerHost.ServerSignatureAlgorithms => _transport.ServerSignatureAlgorithms;

    bool ILayerHost.ServerSupportsHostBoundAuthentication => _transport.ServerSupportsHostBoundAuthentication;

    bool ITransportHost.IsClosed => Phase == SshEnginePhase.Closed;

    bool ITransportHost.IsEventQueueFull => _events.Count > 0 && _eventBytes > MaxEventBytes;

    void ITransportHost.Processed(int payloadLength) =>
        _eventBytes = _events.Count == 0 ? 0 : _eventBytes + payloadLength + EventOverhead;

    /// <summary>For tests: the events not yet read.</summary>
    internal int QueuedEvents => _events.Count;

    void ITransportHost.BeginKeyExchange() => Phase = SshEnginePhase.KeyExchange;

    void ITransportHost.BeginAuthentication() => BeginAuthentication();

    bool ITransportHost.Dispatch(ReadOnlySpan<byte> payload) => Dispatch(payload);

    void ILayerHost.Send(ISshMessage message)
    {
        byte[] payload = message.ToPayload();
        _transport.SendPayload(payload);

        // An authentication message may hold a password.
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(payload);
    }

    void ILayerHost.SendPayload(ReadOnlySpan<byte> payload) => _transport.SendPayload(payload);

    bool ILayerHost.TrySendChaff() => _transport.TrySendChaff();

    bool ILayerHost.PeerSupportsPing => _transport.PeerSupportsPing;

    void ILayerHost.Raise(SshEvent sshEvent) => _events.Enqueue(sshEvent);

    void ILayerHost.PauseInput() => IsInputPaused = true;

    void ILayerHost.ResumeInput() => IsInputPaused = false;

    void ILayerHost.Close(SshException error, SshDisconnectReason reason, string description)
    {
        if (Phase == SshEnginePhase.Closed)
        {
            return;
        }

        _transport.SendDisconnect(reason, description);
        Phase = SshEnginePhase.Closed;
        _transport.Wipe();
        _events.Enqueue(new ConnectionClosed(error));
    }

    void ILayerHost.PeerClosed(SshException error)
    {
        if (Phase != SshEnginePhase.Closed)
        {
            Phase = SshEnginePhase.Closed;
            _transport.Wipe();
            _events.Enqueue(new ConnectionClosed(error));
        }
    }

    void ILayerHost.CompleteAuthentication(string userName, SshSessionPolicy? policy)
    {
        if (Phase != SshEnginePhase.Authentication || (Role == SshRole.Server && policy is null))
        {
            throw new InvalidOperationException("Authentication cannot complete now.");
        }

        Phase = SshEnginePhase.Connection;
        _transport.Authenticated();
        _connection.Authenticated(policy);
        _events.Enqueue(new Authenticated(userName));
    }

    private static TimeSpan? Earliest(TimeSpan? a, TimeSpan? b) => a is null || (b is not null && b < a) ? b : a;
}
