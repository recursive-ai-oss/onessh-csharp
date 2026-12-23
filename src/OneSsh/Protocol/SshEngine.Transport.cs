using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol;

// The transport layer's part of the engine: its commands and message dispatch.
public sealed partial class SshEngine
{
    /// <summary>Client: trusts the host key of <see cref="HostKeyVerificationRequired"/>.</summary>
    public void AcceptHostKey() => _transport.AcceptHostKey();

    // The client checks host key proofs against the session identifier, and binds a forwarded agent to all three.
    internal ReadOnlyMemory<byte> SessionId => _transport.SessionId;

    internal ReadOnlyMemory<byte> ServerHostKey => _transport.ServerHostKey;

    internal ReadOnlyMemory<byte> HostKeySignature => _transport.HostKeySignature;

    /// <summary>Client: refuses the host key; the connection closes with <paramref name="error"/>.</summary>
    public void RejectHostKey(SshHostKeyException error) => _transport.RejectHostKey(error);

    /// <summary>Answers <see cref="SignatureRequired"/> with an SSH signature blob (RFC 4253 §6.6).</summary>
    public void ProvideSignature(ReadOnlySpan<byte> signatureBlob)
    {
        // Only a server signs during key exchange; only a client signs to authenticate.
        if (Role == SshRole.Server)
        {
            _transport.ProvideSignature(signatureBlob);
        }
        else
        {
            _authentication.ProvideSignature(signatureBlob);
        }
    }

    /// <summary>Answers <see cref="SignatureRequired"/> when signing failed. A client moves to its next credential.</summary>
    public void FailSignature()
    {
        if (Role == SshRole.Server)
        {
            _transport.FailSignature();
        }
        else
        {
            _authentication.SkipCredential();
        }
    }

    /// <summary>Starts a new key exchange now.</summary>
    public void RequestKeyExchange() => _transport.RequestKeyExchange();

    /// <summary>Sends <c>ping@openssh.com</c>; only when the peer advertised it.</summary>
    public void SendPing(ReadOnlySpan<byte> data) => _transport.SendPing(data);

    /// <summary>Closes the connection, telling the peer why.</summary>
    public void Disconnect(SshDisconnectReason reason = SshDisconnectReason.ByApplication, string description = "")
    {
        ArgumentNullException.ThrowIfNull(description);
        ((ILayerHost)this).Close(new SshDisconnectedException(reason, description, byPeer: false), reason, description);
    }

    /// <summary>The first keys are in place: the authentication service starts.</summary>
    internal void BeginAuthentication()
    {
        Phase = SshEnginePhase.Authentication;
        _authentication.Start();
    }

    /// <summary>The transport hands the authentication and connection payloads (numbers 5, 6 and 50 to 127) to this; it handles
    /// every other number itself. False for a number the connection protocol does not define, which the transport answers with
    /// SSH_MSG_UNIMPLEMENTED.</summary>
    internal bool Dispatch(ReadOnlySpan<byte> payload)
    {
        switch (payload.IsEmpty ? 0 : payload[0])
        {
            // RFC 4250 §4.1.2: 50 to 79 are authentication, 80 to 127 the connection protocol. The service request and
            // accept (5 and 6) open authentication.
            case 5 or 6 or (>= 50 and <= 79) when Phase is SshEnginePhase.Authentication or SshEnginePhase.Connection:
                _authentication.Receive(payload);
                return true;
            case (>= 80 and <= 82) or (>= 90 and <= 100) when Phase == SshEnginePhase.Connection:
                _connection.Receive(payload);
                return true;
            case (>= 83 and <= 89) or (>= 101 and <= 127) when Phase == SshEnginePhase.Connection:
                return false;
            default:
                throw new SshProtocolException(SshDisconnectReason.ProtocolError, "A message arrived that is not allowed in this state.");
        }
    }
}
