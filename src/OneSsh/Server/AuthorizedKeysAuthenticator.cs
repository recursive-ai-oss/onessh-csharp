using System.Collections.Immutable;
using System.Linq;

namespace RecursiveAI.OneSsh.Server;

/// <summary><c>publickey</c> from <c>authorized_keys</c> text.</summary>
internal sealed class AuthorizedKeysAuthenticator(Func<string, CancellationToken, ValueTask<string?>> lookup, TimeProvider? timeProvider = null)
    : ISshAuthenticator
{
    public const int MaxFileBytes = 4 * 1024 * 1024;

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public ImmutableArray<string> Methods => ["publickey"];

    public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
    {
        if (attempt is not SshPublicKeyAttempt offered || offered.UserName.Length == 0 || !SshAuthenticators.IsStrongEnough(offered.PublicKey)
            || (offered.Certificate is { } c && !c.PublicKey.Equals(offered.PublicKey)))
        {
            return SshAuthenticationResult.Reject;
        }

        string? text = await lookup(offered.UserName, cancellationToken).ConfigureAwait(false);
        if (text is null || text.Length > MaxFileBytes)
        {
            return SshAuthenticationResult.Reject;
        }

        DateTimeOffset now = _time.GetUtcNow();
        // Only LF ends a line, as in sshd(8). Any other character, however much it looks like a break, is part of the line it is
        // in: nothing inside a comment or a quoted value starts another key.
        foreach (Range range in text.AsSpan().Split('\n'))
        {
            ReadOnlySpan<char> line = text.AsSpan(range);
            ReadOnlySpan<char> start = line.TrimStart();
            if (!start.IsEmpty && start[0] != '#' && line.Length <= AuthorizedKey.MaxLineLength
                && AuthorizedKey.TryParse(line.ToString(), _time.LocalTimeZone) is { } entry
                && Grant(entry, offered, now) is { } restriction)
            {
                var principal = new SshPrincipal(offered.UserName);
                return TouchWaived(entry, offered)
                    ? SshAuthenticationResult.AcceptWithoutTouch(principal, restriction)
                    : SshAuthenticationResult.Accept(principal, restriction);
            }
        }

        return SshAuthenticationResult.Reject;
    }

    // A certificate must ask for it too (no-touch-required extension), as well as the authority's line.
    private static bool TouchWaived(AuthorizedKey entry, SshPublicKeyAttempt offered) =>
        entry.NoTouchRequired && UserCertificate.IsSecurityKey(offered.PublicKey)
        && (offered.Certificate is not { } certificate || UserCertificate.AllowsNoTouch(certificate));

    // Lines are tried in file order; one whose conditions fail does not stop a later one.
    private static SshSessionPolicy? Grant(AuthorizedKey entry, SshPublicKeyAttempt offered, DateTimeOffset now)
    {
        if ((entry.NotAfter is { } limit && now >= limit)
            || (entry.From is { } from && !from.Matches(SshAuthenticators.AddressOf(offered)))
            || !SshAuthenticators.IsStrongEnough(entry.Key)
            || !SshAuthenticators.SatisfiesUserChecks(
                offered,
                TouchWaived(entry, offered),
                entry.VerifyRequired || (offered.Certificate is { } c && UserCertificate.RequiresVerification(c))))
        {
            return null;
        }

        if (offered.Certificate is not { } certificate)
        {
            // An authority's line never authenticates the authority's own key.
            return !entry.IsCertificateAuthority && entry.Key.Equals(offered.PublicKey) ? entry.Restriction : null;
        }

        if (!entry.IsCertificateAuthority)
        {
            return null;
        }

        IReadOnlyList<string> principals = entry.Principals is { } named ? named : [offered.UserName];
        SshSessionPolicy? fromCertificate = UserCertificate.Check(certificate, entry.Key, principals, SshAuthenticators.AddressOf(offered), now);

        // Two forced commands must be the same one (sshd(8), command=).
        return fromCertificate is null
            || (fromCertificate.ForcedCommand is { } forced && entry.Restriction.ForcedCommand is { } keyed && forced != keyed)
            ? null
            : entry.Restriction.Restrict(fromCertificate);
    }
}
