using System.Collections.Immutable;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Server;

/// <summary>The answer to an <see cref="SshAuthenticationAttempt"/>.</summary>
public abstract class SshAuthenticationResult
{
    private protected SshAuthenticationResult()
    {
    }

    /// <summary>Refused.</summary>
    public static SshAuthenticationResult Reject { get; } = new SshAuthenticationRejected();

    /// <summary>Accepted as <paramref name="principal"/>. <paramref name="restriction"/> narrows the policy the principal would
    /// otherwise get (as <c>authorized_keys</c> options do); it cannot widen it.</summary>
    public static SshAuthenticationResult Accept(SshPrincipal principal, SshSessionPolicy? restriction = null) =>
        new SshAuthenticationAccepted(principal, restriction);

    /// <summary>As <see cref="Accept"/>, and also when a security key signed without its user being present, as the
    /// <c>no-touch-required</c> option allows.</summary>
    public static SshAuthenticationResult AcceptWithoutTouch(SshPrincipal principal, SshSessionPolicy? restriction = null) =>
        new SshAuthenticationAccepted(principal, restriction) { AllowsAbsentUser = true };

    /// <summary>Accepted so far; one of <paramref name="remainingMethods"/> must also succeed.</summary>
    public static SshAuthenticationResult Partial(params ImmutableArray<string> remainingMethods) =>
        new SshAuthenticationPartial(remainingMethods, null);

    /// <summary>The same, with a narrowing that applies to whatever the connection is granted once it is accepted. Without it, the
    /// restriction of a step that only counts as partial success is lost.</summary>
    public static SshAuthenticationResult Partial(SshSessionPolicy restriction, params ImmutableArray<string> remainingMethods)
    {
        ArgumentNullException.ThrowIfNull(restriction);
        return new SshAuthenticationPartial(remainingMethods, restriction);
    }

    /// <summary>Keyboard-interactive: ask these questions.</summary>
    public static SshAuthenticationResult Prompt(string name, string instruction, params ImmutableArray<SshPrompt> prompts) =>
        new SshAuthenticationPrompt(name, instruction, prompts);

    /// <summary>Password: it must be changed first.</summary>
    public static SshAuthenticationResult ChangePassword(string prompt) => new SshAuthenticationPasswordChange(prompt);
}

/// <summary>See <see cref="SshAuthenticationResult.Reject"/>.</summary>
public sealed class SshAuthenticationRejected : SshAuthenticationResult
{
    internal SshAuthenticationRejected()
    {
    }
}

/// <summary>See <see cref="SshAuthenticationResult.Accept"/>.</summary>
public sealed class SshAuthenticationAccepted : SshAuthenticationResult
{
    internal SshAuthenticationAccepted(SshPrincipal principal, SshSessionPolicy? restriction)
    {
        ArgumentNullException.ThrowIfNull(principal);
        Principal = principal;
        Restriction = restriction;
    }

    /// <summary>True when a security key signature without user presence is accepted too.</summary>
    public bool AllowsAbsentUser { get; internal init; }

    /// <summary>Who authenticated.</summary>
    public SshPrincipal Principal { get; }

    /// <summary>The narrowing, or null.</summary>
    public SshSessionPolicy? Restriction { get; }
}

/// <summary>See <see cref="SshAuthenticationResult.Partial(ImmutableArray{string})"/>.</summary>
public sealed class SshAuthenticationPartial : SshAuthenticationResult
{
    internal SshAuthenticationPartial(ImmutableArray<string> remainingMethods, SshSessionPolicy? restriction)
    {
        RemainingMethods = remainingMethods;
        Restriction = restriction;
    }

    /// <summary>The narrowing this step asks for, or null.</summary>
    public SshSessionPolicy? Restriction { get; }

    /// <summary>The methods that may continue.</summary>
    public ImmutableArray<string> RemainingMethods { get; }
}

/// <summary>See <see cref="SshAuthenticationResult.Prompt"/>.</summary>
public sealed class SshAuthenticationPrompt : SshAuthenticationResult
{
    internal SshAuthenticationPrompt(string name, string instruction, ImmutableArray<SshPrompt> prompts)
    {
        Name = name;
        Instruction = instruction;
        Prompts = prompts;
    }

    /// <summary>A title.</summary>
    public string Name { get; }

    /// <summary>Instructions.</summary>
    public string Instruction { get; }

    /// <summary>The prompts.</summary>
    public ImmutableArray<SshPrompt> Prompts { get; }
}

/// <summary>See <see cref="SshAuthenticationResult.ChangePassword"/>.</summary>
public sealed class SshAuthenticationPasswordChange : SshAuthenticationResult
{
    internal SshAuthenticationPasswordChange(string prompt) => Text = prompt;

    /// <summary>What to tell the user.</summary>
    public string Text { get; }
}

/// <summary>The authenticate stage: one handler over typed attempts.</summary>
/// <remarks>Answer unknown and known users alike, in prompts and partial success too, or the answers tell a client which names
/// exist. A certificate in an attempt has not been checked at all beyond the client holding its key: check the authority's signature,
/// the type, the validity period, the principals and every critical option (an unknown one refuses it), or use
/// <see cref="SshAuthenticators.CertificateAuthorities(RecursiveAI.OneCrypto.Wire.Ssh.SshPublicKey[])"/>. The server does not let one
/// credential count twice in a chain of partial successes.</remarks>
public interface ISshAuthenticator
{
    /// <summary>The method names offered to clients, for example <c>publickey</c>.</summary>
    ImmutableArray<string> Methods { get; }

    /// <summary>Decides one attempt. Return <see cref="SshAuthenticationResult.Reject"/> for anything not recognised. An exception
    /// refuses the attempt.</summary>
    /// <remarks>Called for public key queries too, before the client has proved anything: an
    /// <see cref="SshPublicKeyAttempt"/> whose <see cref="SshPublicKeyAttempt.IsSignatureVerified"/> is false. Do not open anything
    /// costly for one, and leave <see cref="SshPrincipal.State"/> null; a signed attempt follows if the client goes on.</remarks>
    ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken);
}
