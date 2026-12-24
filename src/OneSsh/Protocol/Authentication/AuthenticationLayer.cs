using System.Linq;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol.Authentication;

/// <summary>The authentication protocol (RFC 4252, RFC 4256) for both roles.</summary>
internal sealed partial class AuthenticationLayer : ProtocolLayer
{
    private const string UserAuthService = "ssh-userauth";
    private const string ConnectionService = "ssh-connection";

    // RFC 4252 and RFC 4256 put no bound on these; a hostile peer must meet one.
    private const int MaxUserNameBytes = 1024;
    private const int MaxPasswordBytes = 4096;
    private const int MaxPrompts = 64;

    private readonly IReadOnlyList<string> _signatureAlgorithms;
    private readonly IReadOnlyList<string> _authorityAlgorithms;
    private TimeSpan? _deadline;
    private State _state;

    public AuthenticationLayer(ILayerHost host, SshEngineOptions options)
        : base(host)
    {
        Options = options;
        SshAlgorithmPreferences available = SshAlgorithms.Available(options.Algorithms);
        _signatureAlgorithms = available.PublicKey;
        _authorityAlgorithms = available.CertificateAuthority;
        if (options is SshClientEngineOptions client)
        {
            _used = new bool[client.Credentials.IsDefault ? 0 : client.Credentials.Length];
        }
        else
        {
            _used = [];
            _allowed = [.. ((SshServerEngineOptions)options).AuthenticationMethods.Where(static m => m != "none")];
        }
    }

    private enum State
    {
        Initial,

        /// <summary>The client has asked for the service; the server waits to be asked.</summary>
        ServiceRequested,

        Authenticating,

        Authenticated,

        Failed,
    }

    public SshEngineOptions Options { get; }

    /// <summary>The authentication deadline. It counts from the first time it is asked for, which is right after the engine
    /// starts, so that it covers the key exchange too.</summary>
    public override TimeSpan? NextDeadline =>
        _state is State.Authenticated or State.Failed || Host is SshEngine { Phase: SshEnginePhase.Initial } ? null : Deadline();

    /// <summary>The authentication service may start: a client sends its service request, a server waits for one.</summary>
    public void Start()
    {
        if (_state != State.Initial)
        {
            return;
        }

        _state = State.ServiceRequested;
        Deadline();
        if (Host.Role == SshRole.Client)
        {
            Host.Send(new ServiceRequestMessage(UserAuthService));
        }
    }

    public override void Receive(ReadOnlySpan<byte> payload)
    {
        // RFC 4252 §5.1 and §5.3: whatever belongs to authentication and arrives after success is ignored.
        if (_state is State.Authenticated or State.Failed)
        {
            return;
        }

        if (payload.IsEmpty || _state == State.Initial)
        {
            throw Unexpected();
        }

        if (Host.Role == SshRole.Client)
        {
            ReceiveFromServer(payload);
        }
        else
        {
            ReceiveFromClient(payload);
        }
    }

    public override void Advance()
    {
        if (NextDeadline is { } deadline && Host.Now >= deadline)
        {
            const string Text = "authentication timed out";
            Fail(new SshDisconnectedException(SshDisconnectReason.ByApplication, Text, byPeer: false), SshDisconnectReason.ByApplication, Text);
        }
    }

    public override void Dispose()
    {
        WipePendingAttempt();
        base.Dispose();
    }

    private static SshProtocolException Unexpected() =>
        new(SshDisconnectReason.ProtocolError, "An authentication message arrived that is not allowed in this state.");

    // What the client's MIC covers (RFC 4462 §3.5).
    private static byte[] GssapiMicData(ReadOnlySpan<byte> sessionId, string userName)
    {
        using var writer = new SshWriter();
        writer.WriteString(sessionId);
        writer.WriteNumber(SshMessageNumber.UserAuthRequest);
        writer.WriteUtf8(userName);
        writer.WriteUtf8(ConnectionService);
        writer.WriteUtf8("gssapi-with-mic");
        return writer.Written.ToArray();
    }

    private TimeSpan? Deadline()
    {
        if (_deadline is null && Host.Limits.AuthenticationTimeout > TimeSpan.Zero)
        {
            _deadline = TimeLimit.After(Host.Now, Host.Limits.AuthenticationTimeout);
        }

        return _deadline;
    }

    private void Fail(SshException error, SshDisconnectReason reason, string description)
    {
        _state = State.Failed;
        _decision = Decision.None;
        Host.Close(error, reason, description);
    }

    // The payload may hold a secret, so it is encoded into a buffer that is wiped, not into a copy that is left behind.
    private void SendSecret(ISshMessage message)
    {
        using var writer = new SshWriter();
        message.Write(writer);
        Host.SendPayload(writer.Written);
    }
}
