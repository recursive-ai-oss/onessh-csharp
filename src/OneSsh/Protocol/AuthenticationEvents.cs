using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>Client: the server sent a banner.</summary>
public sealed class BannerReceived(string message) : SshEvent
{
    /// <summary>Untrusted text; strip control characters before showing it.</summary>
    public string Message { get; } = message;
}

/// <summary>Client: a password is needed. Answer with <see cref="SshEngine.ProvidePassword"/> or <see cref="SshEngine.SkipCredential()"/>.</summary>
public sealed class PasswordRequired(SshPasswordCredential credential) : SshEvent
{
    /// <summary>The credential to take it from.</summary>
    public SshPasswordCredential Credential { get; } = credential;
}

/// <summary>Client: the server wants the password changed. Answer with <see cref="SshEngine.ProvideNewPassword"/> or
/// <see cref="SshEngine.SkipCredential()"/>.</summary>
public sealed class PasswordChangeRequired(SshPasswordCredential credential, string prompt) : SshEvent
{
    /// <summary>The credential in use.</summary>
    public SshPasswordCredential Credential { get; } = credential;

    /// <summary>The server's text. Untrusted.</summary>
    public string Prompt { get; } = prompt;
}

/// <summary>Client: keyboard-interactive prompts. Answer with <see cref="SshEngine.RespondToPrompts"/> or
/// <see cref="SshEngine.SkipCredential()"/>.</summary>
public sealed class KeyboardInteractivePrompted(SshKeyboardInteractiveCredential credential, string name, string instruction, IReadOnlyList<SshPrompt> prompts) : SshEvent
{
    /// <summary>The credential answering.</summary>
    public SshKeyboardInteractiveCredential Credential { get; } = credential;

    /// <summary>A title. Untrusted.</summary>
    public string Name { get; } = name;

    /// <summary>Instructions. Untrusted.</summary>
    public string Instruction { get; } = instruction;

    /// <summary>The prompts, possibly none.</summary>
    public IReadOnlyList<SshPrompt> Prompts { get; } = prompts;
}

/// <summary>Client: a GSS-API step is needed (RFC 4462 §3.4). Answer with <see cref="SshEngine.ProvideGssapiToken"/> or
/// <see cref="SshEngine.SkipCredential(string)"/>.</summary>
public sealed class GssapiTokenRequired(
    SshGssapiCredential credential, ReadOnlyMemory<byte> mechanism, ReadOnlyMemory<byte> inputToken, ReadOnlyMemory<byte> authenticationData) : SshEvent
{
    /// <summary>The credential in use.</summary>
    public SshGssapiCredential Credential { get; } = credential;

    /// <summary>The mechanism the server chose, DER-encoded: always Kerberos 5.</summary>
    public ReadOnlyMemory<byte> Mechanism { get; } = mechanism;

    /// <summary>The server's token, untrusted; empty on the first step, when a new context is to be made.</summary>
    public ReadOnlyMemory<byte> InputToken { get; } = inputToken;

    /// <summary>What the MIC of the established context must cover (RFC 4462 §3.5).</summary>
    public ReadOnlyMemory<byte> AuthenticationData { get; } = authenticationData;
}

/// <summary>Server: the client sent a GSS-API token. Give it to the security context and answer with
/// <see cref="SshEngine.AcceptGssapiToken"/> or <see cref="SshEngine.FailGssapi"/>. The engine has checked its size, not its
/// content: refuse any mechanism but Kerberos 5.</summary>
public sealed class GssapiTokenReceived(string userName, ReadOnlyMemory<byte> token, bool isFirst) : SshEvent
{
    /// <summary>The user name sent. Untrusted.</summary>
    public string UserName { get; } = userName;

    /// <summary>The token. Untrusted.</summary>
    public ReadOnlyMemory<byte> Token { get; } = token;

    /// <summary>True when this token starts a new context; any earlier one is to be discarded.</summary>
    public bool IsFirst { get; } = isFirst;
}

/// <summary>Server: verify the client's MIC with the established context. Answer with <see cref="SshEngine.CompleteGssapi"/> only
/// if it holds over exactly <see cref="AuthenticationData"/>, and with <see cref="SshEngine.FailGssapi"/> otherwise.</summary>
public sealed class GssapiMicReceived(ReadOnlyMemory<byte> mic, ReadOnlyMemory<byte> authenticationData) : SshEvent
{
    /// <summary>The MIC. Untrusted.</summary>
    public ReadOnlyMemory<byte> Mic { get; } = mic;

    /// <summary>What it must cover, the session identifier included (RFC 4462 §3.5).</summary>
    public ReadOnlyMemory<byte> AuthenticationData { get; } = authenticationData;
}

/// <summary>Server: decide an authentication attempt. Answer with <see cref="SshEngine.AcceptAuthentication"/>,
/// <see cref="SshEngine.AcceptPublicKey"/>, <see cref="SshEngine.AcceptPartialAuthentication"/>,
/// <see cref="SshEngine.RejectAuthentication"/>, <see cref="SshEngine.SendPrompts"/> or <see cref="SshEngine.RequirePasswordChange"/>.</summary>
public sealed class AuthenticationRequested(SshAuthenticationAttempt attempt) : SshEvent
{
    /// <summary>What the client offered. A public key signature has already been verified when the attempt says so, and a host-based
    /// signature always. A certificate has not been checked against any authority.</summary>
    public SshAuthenticationAttempt Attempt { get; } = attempt;
}

/// <summary>Authentication succeeded; channels may now be opened.</summary>
public sealed class Authenticated(string userName) : SshEvent
{
    /// <summary>The user name.</summary>
    public string UserName { get; } = userName;
}

/// <summary>Server: the engine refused an authentication request by itself, so no <see cref="AuthenticationRequested"/> came of it,
/// or the acceptance could not stand. For audit logs; nothing is to be answered.</summary>
public sealed class AuthenticationAttemptRefused(string userName, string method, string reason, string? keyFingerprint) : SshEvent
{
    /// <summary>The user name sent. Untrusted.</summary>
    public string UserName { get; } = userName;

    /// <summary>The method asked for. Untrusted.</summary>
    public string Method { get; } = method;

    /// <summary>Why, in the engine's words.</summary>
    public string Reason { get; } = reason;

    /// <summary>The key's fingerprint, when a key was read.</summary>
    public string? KeyFingerprint { get; } = keyFingerprint;
}
