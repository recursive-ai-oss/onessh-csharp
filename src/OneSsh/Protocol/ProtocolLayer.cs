using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>Deadlines from limits a caller sets, which may be as long as a <see cref="TimeSpan"/> can say.</summary>
internal static class TimeLimit
{
    public static TimeSpan After(TimeSpan from, TimeSpan wait) =>
        wait > TimeSpan.Zero && from > TimeSpan.MaxValue - wait ? TimeSpan.MaxValue : from + wait;

    /// <summary>What to give a timer for <paramref name="wait"/>: a timer refuses more than about 49 days, so a longer wait is
    /// cut to 24 days. Zero, infinite and negative times are passed on as they are.</summary>
    public static TimeSpan ForTimer(TimeSpan wait) => wait > LongestTimer ? LongestTimer : wait;

    private static readonly TimeSpan LongestTimer = TimeSpan.FromDays(24);
}

/// <summary>What a layer may ask of the engine that holds it. The engine implements this; layers never see each other.</summary>
internal interface ILayerHost
{
    SshRole Role { get; }

    SshLimits Limits { get; }

    /// <summary>The time passed in by the caller's latest Start, Receive or Advance.</summary>
    TimeSpan Now { get; }

    /// <summary>Transport: the exchange hash of the first key exchange. Empty before it.</summary>
    ReadOnlyMemory<byte> SessionId { get; }

    /// <summary>Transport: the server's host key blob of the current keys.</summary>
    ReadOnlyMemory<byte> ServerHostKey { get; }

    /// <summary>Transport: the peer's identification string.</summary>
    string PeerIdentification { get; }

    /// <summary>Transport: the <c>server-sig-algs</c> the server advertised, or empty.</summary>
    IReadOnlyList<string> ServerSignatureAlgorithms { get; }

    /// <summary>Transport: true when the server advertised <c>publickey-hostbound@openssh.com</c> (<c>PROTOCOL</c>).</summary>
    bool ServerSupportsHostBoundAuthentication => false;

    /// <summary>Queues a message for protection and sending; during a key exchange the transport holds it back as RFC 4253 §7.1 requires.</summary>
    void Send(ISshMessage message);

    /// <summary>The same for a payload already encoded.</summary>
    void SendPayload(ReadOnlySpan<byte> payload);

    void Raise(SshEvent sshEvent);

    /// <summary>Transport: bytes queued for the peer and not yet written, including those held back during a key exchange.</summary>
    int PendingOutputBytes => 0;

    /// <summary>Connection: sends <c>keepalive@openssh.com</c> and swallows its reply. Does nothing before authentication.</summary>
    void SendKeepAlive()
    {
    }

    // Sends a packet that carries nothing, the size of one keystroke's. False when the peer takes none or cannot now.
    bool TrySendChaff() => false;

    bool PeerSupportsPing => false;

    /// <summary>Stops processing input until <see cref="ResumeInput"/>, while a decision is pending.</summary>
    void PauseInput();

    void ResumeInput();

    /// <summary>Sends SSH_MSG_DISCONNECT, closes the engine and raises <see cref="ConnectionClosed"/>.</summary>
    void Close(SshException error, SshDisconnectReason reason, string description);

    /// <summary>The peer disconnected or the transport ended: close without sending anything.</summary>
    void PeerClosed(SshException error);

    /// <summary>Authentication calls this once it has succeeded, with the policy on a server and null on a client. The engine then
    /// moves to the connection phase and tells the other layers (delayed compression, channels).</summary>
    void CompleteAuthentication(string userName, SshSessionPolicy? policy);
}

/// <summary>One protocol layer inside the engine.</summary>
internal abstract class ProtocolLayer(ILayerHost host) : IDisposable
{
    protected ILayerHost Host { get; } = host;

    /// <summary>The earliest time this layer needs <see cref="Advance"/>, or null.</summary>
    public virtual TimeSpan? NextDeadline => null;

    /// <summary>Handles one payload whose message number belongs to this layer. A violation raises <see cref="SshProtocolException"/>.</summary>
    public abstract void Receive(ReadOnlySpan<byte> payload);

    /// <summary>Runs what is due at <see cref="ILayerHost.Now"/>. Reports failures through <see cref="ILayerHost.Close"/>, never by
    /// throwing.</summary>
    public virtual void Advance()
    {
    }

    public virtual void Dispose()
    {
    }
}
