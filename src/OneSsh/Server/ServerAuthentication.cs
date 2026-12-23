using System.Collections.Immutable;
using System.Net;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

/// <summary>The answer the engine is to get for one authentication attempt.</summary>
internal sealed record AuthenticationDecision
{
    public enum Kind
    {
        Reject,
        Accept,
        AcceptPublicKey,
        Partial,
        Prompt,
        ChangePassword,

        /// <summary>The server cannot go on: the policy could not be obtained.</summary>
        Disconnect,
    }

    public required Kind Action { get; init; }

    public SshPrincipal? Principal { get; init; }

    public SshSessionPolicy? Policy { get; init; }

    public bool AllowAbsentUser { get; init; }

    public ImmutableArray<string> Methods { get; init; }

    public SshAuthenticationPrompt? Prompt { get; init; }

    public string? Text { get; init; }

    public void Apply(IProtocolEngine engine)
    {
        switch (Action)
        {
            case Kind.Accept:
                engine.AcceptAuthentication(Policy!, AllowAbsentUser);
                break;
            case Kind.AcceptPublicKey:
                engine.AcceptPublicKey();
                break;
            case Kind.Partial:
                engine.AcceptPartialAuthentication(Methods);
                break;
            case Kind.Prompt:
                engine.SendPrompts(Prompt!.Name, Prompt.Instruction, Prompt.Prompts);
                break;
            case Kind.ChangePassword:
                engine.RequirePasswordChange(Text!);
                break;
            case Kind.Disconnect:
                engine.Disconnect(SshDisconnectReason.ByApplication, "the server could not authorize this login");
                break;
            default:
                engine.RejectAuthentication();
                break;
        }
    }
}

/// <summary>The authenticate and authorize stages of one connection.</summary>
internal sealed class ServerAuthentication(SshServerState state, string connectionId, EndPoint? remoteEndPoint)
{
    private static readonly AuthenticationDecision Rejected = new() { Action = AuthenticationDecision.Kind.Reject };

    // What the steps accepted as partial success asked for. Restrictions only narrow, so they accumulate for the whole connection.
    private SshSessionPolicy? _partialRestriction;

    // The credentials that already counted as partial success: the same one twice is not two factors.
    private readonly HashSet<string> _used = new(StringComparer.Ordinal);

    /// <summary>Takes the state objects of the principals the authenticator returns.</summary>
    public PrincipalStates States { get; } = new();

    /// <summary>Runs the authenticator. Cancellation is the only exception that escapes.</summary>
    public async ValueTask<AuthenticationDecision> DecideAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
    {
        attempt.RemoteEndPoint = remoteEndPoint;
        attempt.ConnectionId = connectionId;
        SshAuthenticationResult result = SshAuthenticationResult.Reject;
        string credential = CredentialOf(attempt);
        if (!_used.Contains(credential))
        {
            try
            {
                // WaitAsync so that an authenticator which ignores the token cannot outlive the grace time.
                result = await AskAsync(attempt, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
            }
        }

        // Secure whatever the authenticator looked at: a signature without the user present needs an acceptance that says so.
        if (attempt is SshPublicKeyAttempt { SecurityKeyFlags: { } flags } && (flags & SshAuthenticators.UserPresent) == 0
            && result is not SshAuthenticationAccepted { AllowsAbsentUser: true })
        {
            result = SshAuthenticationResult.Reject;
        }

        cancellationToken.ThrowIfCancellationRequested();
        bool query = attempt is SshPublicKeyAttempt { IsSignatureVerified: false };
        AuthenticationDecision decision = result switch
        {
            // A query is only ever told that the key would do.
            SshAuthenticationAccepted or SshAuthenticationPartial when query => new() { Action = AuthenticationDecision.Kind.AcceptPublicKey },
            SshAuthenticationAccepted accepted => await AuthorizeAsync(accepted, cancellationToken).ConfigureAwait(false),
            SshAuthenticationPartial partial => Partial(partial, credential),
            SshAuthenticationPrompt prompt when attempt is SshKeyboardInteractiveAttempt =>
                new() { Action = AuthenticationDecision.Kind.Prompt, Prompt = prompt },
            SshAuthenticationPasswordChange change when attempt is SshPasswordAttempt =>
                new() { Action = AuthenticationDecision.Kind.ChangePassword, Text = change.Text },
            _ => Rejected,
        };

        if (decision.Action is not (AuthenticationDecision.Kind.Prompt or AuthenticationDecision.Kind.ChangePassword))
        {
            state.Audit(new SshAuthenticationAudit(
                state.Time.GetUtcNow(),
                connectionId,
                remoteEndPoint,
                attempt.UserName,
                SshAuthenticationMethods.NameOf(attempt),
                KeyOf(attempt)?.Fingerprint,
                decision.Action is AuthenticationDecision.Kind.Accept or AuthenticationDecision.Kind.AcceptPublicKey or AuthenticationDecision.Kind.Partial)
            {
                IsQuery = query,
            });
        }

        return decision;
    }

    // Ownership is taken inside the call, so that an answer nobody is waiting for any more is still released.
    private async Task<SshAuthenticationResult> AskAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
    {
        SshAuthenticationResult result = await state.Settings.Authenticator.AuthenticateAsync(attempt, cancellationToken).ConfigureAwait(false);
        if (result is SshAuthenticationAccepted accepted)
        {
            States.Add(accepted.Principal.State);
        }

        return result;
    }

    /// <summary>Records an attempt the protocol core refused by itself. The names are the client's and untrusted.</summary>
    public void Refused(AuthenticationAttemptRefused refused) => state.Audit(
        new SshAuthenticationAudit(
            state.Time.GetUtcNow(), connectionId, remoteEndPoint, refused.UserName, refused.Method, refused.KeyFingerprint, false)
        {
            Refusal = refused.Reason,
        });

    /// <summary>Records the grant; call it once the engine has taken the decision.</summary>
    public void Granted(AuthenticationDecision decision)
    {
        SshSessionPolicy policy = decision.Policy!;
        SshSessionPolicy redacted = policy with
        {
            Environment = policy.Environment.ToImmutableDictionary(pair => pair.Key, _ => "", policy.Environment.KeyComparer),
        };
        state.Audit(new SshPolicyAudit(state.Time.GetUtcNow(), connectionId, remoteEndPoint, decision.Principal!.WithoutState(), redacted));
    }

    private static SshPublicKey? KeyOf(SshAuthenticationAttempt attempt) => attempt switch
    {
        SshPublicKeyAttempt publicKey => publicKey.PublicKey,
        SshHostBasedAttempt hostBased => hostBased.HostKey,
        _ => null,
    };

    // A key is one credential however it is offered (public key, certificate, host-based); other methods count once each.
    private static string CredentialOf(SshAuthenticationAttempt attempt) =>
        KeyOf(attempt) is { } key ? key.Fingerprint : SshAuthenticationMethods.NameOf(attempt);

    private AuthenticationDecision Partial(SshAuthenticationPartial partial, string credential)
    {
        _used.Add(credential);
        if (partial.Restriction is { } restriction)
        {
            _partialRestriction = _partialRestriction?.Restrict(restriction) ?? restriction;
        }

        return new() { Action = AuthenticationDecision.Kind.Partial, Methods = partial.RemainingMethods };
    }

    private async ValueTask<AuthenticationDecision> AuthorizeAsync(SshAuthenticationAccepted accepted, CancellationToken cancellationToken)
    {
        SshSessionPolicy policy;
        try
        {
            policy = state.Settings.Authorize is { } authorize
                ? await authorize(accepted.Principal, cancellationToken).AsTask().WaitAsync(cancellationToken).ConfigureAwait(false)
                : state.Settings.Policy;
            if (_partialRestriction is { } partial)
            {
                policy = policy.Restrict(partial);
            }

            if (accepted.Restriction is { } restriction)
            {
                policy = policy.Restrict(restriction);
            }
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return new() { Action = AuthenticationDecision.Kind.Disconnect };
        }

        return new()
        {
            Action = AuthenticationDecision.Kind.Accept,
            Principal = accepted.Principal,
            Policy = policy,
            AllowAbsentUser = accepted.AllowsAbsentUser,
        };
    }
}
