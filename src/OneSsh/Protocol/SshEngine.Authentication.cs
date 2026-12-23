using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol;

// The authentication layer's part of the engine.
public sealed partial class SshEngine
{
    /// <summary>Client: answers <see cref="PasswordRequired"/> with the UTF-8 password. The span is copied and the copy wiped after use.</summary>
    public void ProvidePassword(ReadOnlySpan<byte> password) => _authentication.ProvidePassword(password);

    /// <summary>Client: answers <see cref="PasswordChangeRequired"/>.</summary>
    public void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword) =>
        _authentication.ProvideNewPassword(oldPassword, newPassword);

    /// <summary>Client: answers <see cref="KeyboardInteractivePrompted"/>, one UTF-8 response per prompt. The arrays are wiped after use.</summary>
    public void RespondToPrompts(IReadOnlyList<byte[]> responses) => _authentication.RespondToPrompts(responses);

    /// <summary>Client: answers <see cref="GssapiTokenRequired"/>. <paramref name="complete"/> is true when the context is
    /// established, and <paramref name="mic"/> is then the MIC over the authentication data; otherwise the token must not be empty.
    /// The context must be able to protect a message.</summary>
    public void ProvideGssapiToken(ReadOnlySpan<byte> outputToken, bool complete, ReadOnlySpan<byte> mic = default) =>
        _authentication.ProvideGssapiToken(outputToken, complete, mic);

    /// <summary>Client: gives up on the credential asked about and adds <paramref name="reason"/> to the
    /// <see cref="SshAuthenticationException"/>, should nothing else succeed.</summary>
    public void SkipCredential(string reason) => _authentication.SkipCredential(reason);

    /// <summary>Server: answers <see cref="GssapiTokenReceived"/> with the context's token, possibly empty once
    /// <paramref name="complete"/>.</summary>
    public void AcceptGssapiToken(ReadOnlySpan<byte> outputToken, bool complete) => _authentication.AcceptGssapiToken(outputToken, complete);

    /// <summary>Server: answers <see cref="GssapiMicReceived"/> when the MIC holds. The principal then comes back as an
    /// <see cref="AuthenticationRequested"/> to be accepted or refused; this alone authenticates nobody.</summary>
    public void CompleteGssapi(string principalName) => _authentication.CompleteGssapi(principalName);

    /// <summary>Server: the context or the MIC failed. The client is only told that authentication failed;
    /// <paramref name="reason"/> goes to <see cref="AuthenticationAttemptRefused"/>.</summary>
    public void FailGssapi(string reason) => _authentication.FailGssapi(reason);

    /// <summary>Client: gives up on the credential asked about and tries the next.</summary>
    public void SkipCredential() => _authentication.SkipCredential();

    /// <summary>Server: the attempt is good; grant <paramref name="policy"/> and nothing more. Throws for a public key attempt
    /// whose signature was not verified: a query never authenticates. A security key signature made without its user present is
    /// refused unless <paramref name="allowAbsentUser"/> (<c>no-touch-required</c>).</summary>
    public void AcceptAuthentication(SshSessionPolicy policy, bool allowAbsentUser = false) => _authentication.Accept(policy, allowAbsentUser);

    /// <summary>Server: answers a public key query (no signature) with SSH_MSG_USERAUTH_PK_OK. This does not authenticate.</summary>
    public void AcceptPublicKey() => _authentication.AcceptPublicKey();

    /// <summary>Server: the attempt is good but more is needed; these methods may continue.</summary>
    public void AcceptPartialAuthentication(IReadOnlyList<string> remainingMethods) => _authentication.AcceptPartial(remainingMethods);

    /// <summary>Server: refuses the attempt.</summary>
    public void RejectAuthentication() => _authentication.Reject();

    /// <summary>Server: asks keyboard-interactive questions.</summary>
    public void SendPrompts(string name, string instruction, IReadOnlyList<SshPrompt> prompts) =>
        _authentication.SendPrompts(name, instruction, prompts);

    /// <summary>Server: tells the client its password must change.</summary>
    public void RequirePasswordChange(string prompt) => _authentication.RequirePasswordChange(prompt);
}
