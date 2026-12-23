using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>The peer's identification string arrived.</summary>
public sealed class PeerIdentified(string identification) : SshEvent
{
    /// <summary>For example <c>SSH-2.0-OpenSSH_10.6</c>. Untrusted text.</summary>
    public string Identification { get; } = identification;
}

/// <summary>Client: the server's host key must be trusted or refused. The exchange signature has already been verified.
/// Answer with <see cref="SshEngine.AcceptHostKey"/> or <see cref="SshEngine.RejectHostKey"/>.</summary>
public sealed class HostKeyVerificationRequired(SshPublicKey hostKey, SshCertificate? certificate, string algorithm) : SshEvent
{
    /// <summary>The host's public key (the certified key when a certificate was sent).</summary>
    public SshPublicKey HostKey { get; } = hostKey;

    /// <summary>The host certificate, or null.</summary>
    public SshCertificate? Certificate { get; } = certificate;

    /// <summary>The negotiated host key algorithm.</summary>
    public string Algorithm { get; } = algorithm;
}

/// <summary>A signature is needed: a server's host key signature, or a client's user or host-based authentication.
/// Answer with <see cref="SshEngine.ProvideSignature"/> or <see cref="SshEngine.FailSignature"/>.</summary>
public sealed class SignatureRequired(ReadOnlyMemory<byte> publicKeyBlob, string algorithm, ReadOnlyMemory<byte> data, SshCredential? credential) : SshEvent
{
    /// <summary>The blob of the key or certificate that must sign.</summary>
    public ReadOnlyMemory<byte> PublicKeyBlob { get; } = publicKeyBlob;

    /// <summary>The signature algorithm name, for example <c>rsa-sha2-512</c>.</summary>
    public string Algorithm { get; } = algorithm;

    /// <summary>The bytes to sign.</summary>
    public ReadOnlyMemory<byte> Data { get; } = data;

    /// <summary>Client: the credential that holds the key. Null for a server's host key.</summary>
    public SshCredential? Credential { get; } = credential;
}

/// <summary>The algorithms of one key exchange.</summary>
/// <param name="KeyExchange">The method.</param>
/// <param name="HostKey">The host key algorithm.</param>
/// <param name="CipherClientToServer">The cipher towards the server.</param>
/// <param name="CipherServerToClient">The cipher towards the client.</param>
/// <param name="MacClientToServer">The MAC towards the server, or null for an AEAD.</param>
/// <param name="MacServerToClient">The MAC towards the client, or null for an AEAD.</param>
/// <param name="CompressionClientToServer">The compression towards the server.</param>
/// <param name="CompressionServerToClient">The compression towards the client.</param>
/// <param name="StrictKeyExchange">True when both sides use strict key exchange.</param>
public sealed record SshNegotiatedAlgorithms(
    string KeyExchange,
    string HostKey,
    string CipherClientToServer,
    string CipherServerToClient,
    string? MacClientToServer,
    string? MacServerToClient,
    string CompressionClientToServer,
    string CompressionServerToClient,
    bool StrictKeyExchange);

/// <summary>New keys are in use.</summary>
public sealed class KeyExchangeCompleted(SshNegotiatedAlgorithms algorithms, bool isInitial) : SshEvent
{
    /// <summary>What was negotiated.</summary>
    public SshNegotiatedAlgorithms Algorithms { get; } = algorithms;

    /// <summary>True for the first exchange, false for a rekey.</summary>
    public bool IsInitial { get; } = isInitial;
}

/// <summary>The peer sent SSH_MSG_DEBUG.</summary>
public sealed class DebugReceived(string message, bool alwaysDisplay) : SshEvent
{
    /// <summary>Untrusted text.</summary>
    public string Message { get; } = message;

    /// <summary>True when the peer asks for it to be shown.</summary>
    public bool AlwaysDisplay { get; } = alwaysDisplay;
}

/// <summary>The reply to <see cref="SshEngine.SendPing"/>.</summary>
public sealed class PongReceived(ReadOnlyMemory<byte> data) : SshEvent
{
    /// <summary>The echoed bytes.</summary>
    public ReadOnlyMemory<byte> Data { get; } = data;
}

/// <summary>The connection is over. This is the last event; flush <see cref="SshEngine.Output"/> and close the transport.</summary>
public sealed class ConnectionClosed(SshException error) : SshEvent
{
    /// <summary>Why: a <see cref="SshDisconnectedException"/>, <see cref="SshProtocolException"/>, <see cref="SshNegotiationException"/>,
    /// <see cref="SshAuthenticationException"/> or host key exception.</summary>
    public SshException Error { get; } = error;
}
