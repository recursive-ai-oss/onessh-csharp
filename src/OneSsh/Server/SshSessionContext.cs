using System.Collections.Immutable;
using System.Net;
using System.Threading;
using RecursiveAI.OneSsh.Terminal;
using System.Text;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Server;

/// <summary>What a session was asked to run.</summary>
public enum SshSessionKind
{
    /// <summary>A shell.</summary>
    Shell,

    /// <summary>A command.</summary>
    Exec,

    /// <summary>A named subsystem.</summary>
    Subsystem,
}

/// <summary>Serves one session and returns its exit status, unless it reported a signal with
/// <see cref="SshSessionContext.ReportExitSignal"/>. Cancellation means the channel or connection is gone.</summary>
public delegate Task<int> SshSessionHandler(SshSessionContext session, CancellationToken cancellationToken);

/// <summary>One session as its handler sees it. Everything here has already passed the principal's policy.</summary>
public sealed class SshSessionContext
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>The connection, as in <see cref="SshConnectionInfo.ConnectionId"/>; empty only in a context built by hand.</summary>
    public string ConnectionId { get; init; } = "";

    /// <summary>Who.</summary>
    public required SshPrincipal Principal { get; init; }

    /// <summary>The SSH user name.</summary>
    public required string UserName { get; init; }

    /// <summary>What was asked for.</summary>
    public required SshSessionKind Kind { get; init; }

    /// <summary>The command of an exec session exactly as it arrived (the forced command when the policy has one), or null for
    /// other sessions. Any bytes: this is what to run.</summary>
    public ReadOnlyMemory<byte>? CommandBytes { get; init; }

    /// <summary><see cref="CommandBytes"/> as text. A command that is not valid UTF-8 is never altered to fit: this then throws
    /// <see cref="DecoderFallbackException"/>, which ends the session if not caught. Decide on the bytes to serve such commands.</summary>
    public string? Command => CommandBytes is { } bytes ? StrictUtf8.GetString(bytes.Span) : null;

    /// <summary>What the client asked to run when a forced command replaced it (<c>SSH_ORIGINAL_COMMAND</c>), or null.</summary>
    public ReadOnlyMemory<byte>? OriginalCommandBytes { get; init; }

    /// <summary>The subsystem name, or null.</summary>
    public string? Subsystem { get; init; }

    /// <summary>The accepted and policy-set variables and, under a forced command or over a connection whose addresses are known,
    /// <c>SSH_ORIGINAL_COMMAND</c>, <c>SSH_CONNECTION</c> and <c>SSH_CLIENT</c>. The client cannot set those three names or
    /// <c>SSH_TTY</c>, nor replace a variable of the policy. With a forwarded agent, <c>SSH_AUTH_SOCK</c> names its socket; the client
    /// cannot set that name either.</summary>
    public ImmutableDictionary<string, string> Environment { get; init; } = ImmutableDictionary<string, string>.Empty;

    /// <summary>The pseudo-terminal asked for and granted, or null.</summary>
    public PtyRequest? Terminal { get; init; }

    /// <summary>What the connection had agreed when the session started; null only in a context built by hand. Every exchange,
    /// rekeys included, is also audited as <see cref="SshKeyExchangeAudit"/>.</summary>
    public SshTransportInfo? Transport { get; init; }

    /// <summary>
    /// The client's standard input. A read returns 0 only for a real end of the client's input: it sent end of file, or it closed the
    /// channel (which also cancels the handler's token, so a read given the token may throw
    /// <see cref="OperationCanceledException"/> instead). A lost connection is never end of file: a read in progress or made
    /// afterwards returns what had arrived and then throws <see cref="SshDisconnectedException"/>, or
    /// <see cref="OperationCanceledException"/> when given the token.
    /// </summary>
    public required Stream StandardInput { get; init; }

    /// <summary>Standard output, with backpressure from the client's window.</summary>
    public required Stream StandardOutput { get; init; }

    /// <summary>Standard error.</summary>
    public required Stream StandardError { get; init; }

    /// <summary>The client's address, when known.</summary>
    public EndPoint? RemoteEndPoint { get; init; }

    /// <summary>The server's address the client connected to, when known. It is not known for a connection served over a stream.</summary>
    public EndPoint? LocalEndPoint { get; init; }

    // Which of Environment came from the client: a process backend lets its own variables win over these.
    internal ImmutableHashSet<string> ClientVariables { get; init; } = ImmutableHashSet<string>.Empty;

    // Audits a process started for this session: its identifier, and how it ended once that is known.
    internal Action<int, SshProcessExit?, bool>? ProcessAudit { get; init; }

    // A program is started before its handler can subscribe, so what arrives meanwhile is kept: the last size, and the signals in
    // order, up to a bound.
    private const int MaxPendingSignals = 16;

    private readonly Lock _events = new();
    private Action<WindowChangeRequest>? _windowChanged;
    private Action<string>? _signalReceived;
    private WindowChangeRequest? _pendingSize;
    private List<string>? _pendingSignals;

    /// <summary>The terminal size changed. The first subscriber is also told the last size that arrived before it subscribed.</summary>
    public event Action<WindowChangeRequest>? WindowChanged
    {
        add
        {
            lock (_events)
            {
                _windowChanged += value;
                if (value is not null && _pendingSize is { } size)
                {
                    _pendingSize = null;
                    value(size);
                }
            }
        }

        remove
        {
            lock (_events)
            {
                _windowChanged -= value;
            }
        }
    }

    /// <summary>A signal (name without SIG) or a break (<c>BREAK</c>) arrived. The first subscriber is also told, in order, the first 16
    /// that arrived before it subscribed.</summary>
    public event Action<string>? SignalReceived
    {
        add
        {
            lock (_events)
            {
                _signalReceived += value;
                if (value is not null && _pendingSignals is { } signals)
                {
                    _pendingSignals = null;
                    foreach (string signal in signals)
                    {
                        value(signal);
                    }
                }
            }
        }

        remove
        {
            lock (_events)
            {
                _signalReceived -= value;
            }
        }
    }

    /// <summary>
    /// Says the session's program was ended by a signal. The client is then sent <c>exit-signal</c> (RFC 4254 §6.10) instead of the
    /// number the handler returns. The last call wins; a handler that fails after it ends the session with status 255 as usual.
    /// </summary>
    /// <param name="signal">The signal's name without <c>SIG</c>, such as <c>TERM</c>, or a local name with <c>@</c> and a domain.</param>
    /// <param name="coreDumped">True when the program dumped core.</param>
    /// <exception cref="ArgumentException">The name is empty, longer than 64 characters or not printable ASCII.</exception>
    public void ReportExitSignal(string signal, bool coreDumped = false)
    {
        ArgumentException.ThrowIfNullOrEmpty(signal);
        if (signal.Length > 64 || signal.AsSpan().ContainsAnyExceptInRange('!', '~'))
        {
            throw new ArgumentException("A signal name is at most 64 printable ASCII characters.", nameof(signal));
        }

        ExitSignal = new ExitSignalRequest(signal, coreDumped, "", "");
    }

    internal ExitSignalRequest? ExitSignal { get; private set; }

    internal void OnWindowChanged(WindowChangeRequest size)
    {
        lock (_events)
        {
            if (_windowChanged is { } handler)
            {
                handler(size);
            }
            else
            {
                _pendingSize = size;
            }
        }
    }

    internal void OnSignal(string signal)
    {
        lock (_events)
        {
            if (_signalReceived is { } handler)
            {
                handler(signal);
            }
            else if ((_pendingSignals ??= []).Count < MaxPendingSignals)
            {
                _pendingSignals.Add(signal);
            }
        }
    }
}
