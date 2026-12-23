using System.Net;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Server;

/// <summary>One thing a client offered to prove who it is. The engine builds these; secrets in them are wiped once the attempt is
/// answered, so copy nothing you do not need.</summary>
public abstract class SshAuthenticationAttempt
{
    private protected SshAuthenticationAttempt(string userName, ReadOnlyMemory<byte> sessionId)
    {
        UserName = userName;
        SessionId = sessionId;
    }

    /// <summary>The user name sent. Untrusted.</summary>
    public string UserName { get; }

    /// <summary>The connection's session identifier.</summary>
    public ReadOnlyMemory<byte> SessionId { get; }

    /// <summary>The client's address, when the runtime knows it.</summary>
    public EndPoint? RemoteEndPoint { get; internal set; }

    /// <summary>The connection, as in <see cref="SshConnectionInfo.ConnectionId"/>.</summary>
    public string ConnectionId { get; internal set; } = "";
}

/// <summary>The <c>none</c> method: no proof at all.</summary>
public sealed class SshNoneAttempt : SshAuthenticationAttempt
{
    internal SshNoneAttempt(string userName, ReadOnlyMemory<byte> sessionId)
        : base(userName, sessionId)
    {
    }
}

/// <summary>A password. Verify it with a slow password hash and a constant-time comparison.</summary>
public sealed class SshPasswordAttempt : SshAuthenticationAttempt
{
    internal SshPasswordAttempt(string userName, ReadOnlyMemory<byte> sessionId, ReadOnlyMemory<byte> password, ReadOnlyMemory<byte>? newPassword)
        : base(userName, sessionId)
    {
        Password = password;
        NewPassword = newPassword;
    }

    /// <summary>The password, UTF-8.</summary>
    public ReadOnlyMemory<byte> Password { get; }

    /// <summary>The replacement password when the client answers a change request.</summary>
    public ReadOnlyMemory<byte>? NewPassword { get; }
}

/// <summary>A public key or certificate.</summary>
public sealed class SshPublicKeyAttempt : SshAuthenticationAttempt
{
    internal SshPublicKeyAttempt(string userName, ReadOnlyMemory<byte> sessionId, SshPublicKey publicKey, SshCertificate? certificate, string algorithm, bool isSignatureVerified)
        : base(userName, sessionId)
    {
        PublicKey = publicKey;
        Certificate = certificate;
        Algorithm = algorithm;
        IsSignatureVerified = isSignatureVerified;
    }

    /// <summary>The key (the certified key for a certificate).</summary>
    public SshPublicKey PublicKey { get; }

    /// <summary>The certificate, not yet checked against any authority, or null.</summary>
    public SshCertificate? Certificate { get; }

    /// <summary>The signature algorithm.</summary>
    public string Algorithm { get; }

    /// <summary>For a security key's verified signature, the flags the authenticator signed (<c>PROTOCOL.u2f</c>): 0x01 the user
    /// was present (touched it), 0x04 the user was verified (a PIN or biometric). Null for other keys and queries, and when the
    /// protocol core has not reported them; a signature it accepts then had the user present. The built-in authenticators require
    /// presence unless told otherwise. A custom one may ignore this: a signature without presence is refused unless the answer is
    /// <see cref="SshAuthenticationResult.AcceptWithoutTouch"/>.</summary>
    public byte? SecurityKeyFlags { get; internal init; }

    /// <summary>False when the client only asks whether the key would be accepted. Accepting then does not authenticate.</summary>
    public bool IsSignatureVerified { get; }
}

/// <summary>Keyboard-interactive: empty on the first step, then the answers to the prompts sent.</summary>
public sealed class SshKeyboardInteractiveAttempt : SshAuthenticationAttempt
{
    internal SshKeyboardInteractiveAttempt(string userName, ReadOnlyMemory<byte> sessionId, IReadOnlyList<ReadOnlyMemory<byte>>? responses)
        : base(userName, sessionId)
    {
        Responses = responses;
    }

    /// <summary>Null on the first step; otherwise one UTF-8 answer per prompt.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>>? Responses { get; }
}

/// <summary>Host-based: the client host vouches for its user. The host signature has been verified.</summary>
public sealed class SshHostBasedAttempt : SshAuthenticationAttempt
{
    internal SshHostBasedAttempt(string userName, ReadOnlyMemory<byte> sessionId, SshPublicKey hostKey, SshCertificate? hostCertificate, string clientHostName, string clientUserName)
        : base(userName, sessionId)
    {
        HostKey = hostKey;
        HostCertificate = hostCertificate;
        ClientHostName = clientHostName;
        ClientUserName = clientUserName;
    }

    /// <summary>The client host's key.</summary>
    public SshPublicKey HostKey { get; }

    /// <summary>The client host's certificate, or null.</summary>
    public SshCertificate? HostCertificate { get; }

    /// <summary>The host name the client claims.</summary>
    public string ClientHostName { get; }

    /// <summary>The user name on the client host.</summary>
    public string ClientUserName { get; }
}

/// <summary><c>gssapi-with-mic</c>: the context is established and the MIC verified.</summary>
public sealed class SshGssapiAttempt : SshAuthenticationAttempt
{
    internal SshGssapiAttempt(string userName, ReadOnlyMemory<byte> sessionId, string principalName)
        : base(userName, sessionId)
    {
        PrincipalName = principalName;
    }

    /// <summary>The authenticated GSS-API principal, for example <c>alice@EXAMPLE.COM</c>.</summary>
    public string PrincipalName { get; }
}
