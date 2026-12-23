using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Wire.Ssh;
using Gss = RecursiveAI.OneSsh.Gssapi.Kerberos;

namespace RecursiveAI.OneSsh.Server;

/// <summary>The built-in authenticators, which compose.</summary>
public static class SshAuthenticators
{
    /// <summary>Public keys from one <c>authorized_keys</c> file, options applied. The principal is the user name, and any user name
    /// is accepted with a listed key, so use this for a server with one account or decide the policy per principal. The file is read
    /// for every attempt (at most 4 MiB); a file that cannot be read, or a line that is not fully understood, grants nothing.</summary>
    public static ISshAuthenticator AuthorizedKeys(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return new AuthorizedKeysAuthenticator(async (_, cancellationToken) =>
        {
            try
            {
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0, useAsync: true);
                return await ReadTextAsync(file, AuthorizedKeysAuthenticator.MaxFileBytes, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        });
    }

    // Anyone can make this run before authenticating, so memory follows what the file holds, not the cap. The length is only a first
    // look: the file may grow while it is read, and no more than one byte past the cap is ever taken.
    internal static async ValueTask<string?> ReadTextAsync(Stream file, int maxBytes, CancellationToken cancellationToken)
    {
        long length = file.CanSeek ? file.Length : 0;
        if (length > maxBytes)
        {
            return null;
        }

        // One byte more than expected, so that a single pass also sees the end.
        var bytes = new byte[(int)Math.Min(Math.Max(length + 1, 256), maxBytes + 1L)];
        int read = 0;
        while (true)
        {
            read += await file.ReadAtLeastAsync(bytes.AsMemory(read), bytes.Length - read, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
            if (read > maxBytes)
            {
                return null;
            }

            if (read < bytes.Length)
            {
                return Encoding.UTF8.GetString(bytes, 0, read);
            }

            Array.Resize(ref bytes, (int)Math.Min(bytes.Length * 2L, maxBytes + 1L));
        }
    }

    /// <summary>Public keys from <c>authorized_keys</c> text looked up per user; a null result refuses the user. The principal is the
    /// user name. Options apply as for a file.</summary>
    public static ISshAuthenticator AuthorizedKeys(Func<string, CancellationToken, ValueTask<string?>> lookup)
    {
        ArgumentNullException.ThrowIfNull(lookup);
        return new AuthorizedKeysAuthenticator(lookup);
    }

    /// <summary>Passwords checked by the application; null refuses. The verifier must compare in constant time. Requests to change a
    /// password are refused. For a built-in list use <see cref="SshPasswordList"/>.</summary>
    public static ISshAuthenticator Password(Func<string, ReadOnlyMemory<byte>, CancellationToken, ValueTask<SshPrincipal?>> verify)
    {
        ArgumentNullException.ThrowIfNull(verify);
        return new PasswordAuthenticator(verify);
    }

    /// <summary>User certificates from trusted authorities whose principals include the user name. The principal is the user name; the
    /// certificate's <c>force-command</c> and permissions narrow the policy.</summary>
    public static ISshAuthenticator CertificateAuthorities(params SshPublicKey[] trustedAuthorities) =>
        CertificateAuthorities(trustedAuthorities, isRevoked: null);

    /// <summary>The same with a revocation check of the application's own. For a key revocation list file use
    /// <see cref="RevokedKeys"/>, which also covers the other authenticators.</summary>
    /// <param name="trustedAuthorities">The authorities.</param>
    /// <param name="isRevoked">Called for a certificate from a trusted authority; true refuses it. An exception refuses it too.</param>
    public static ISshAuthenticator CertificateAuthorities(IEnumerable<SshPublicKey> trustedAuthorities, Func<SshCertificate, bool>? isRevoked)
    {
        ArgumentNullException.ThrowIfNull(trustedAuthorities);
        return new CertificateAuthorityAuthenticator([.. trustedAuthorities], isRevoked);
    }

    /// <summary>Kerberos logins (<c>gssapi-with-mic</c>) where the principal is exactly the user name in one of
    /// <paramref name="realms"/>: user <c>alice</c> is <c>alice@EXAMPLE.COM</c> and no other name, instance or realm. The principal
    /// of the session is the user name.</summary>
    /// <remarks>The server's keys come from the system: the keytab (<c>KRB5_KTNAME</c>, or <c>/etc/krb5.keytab</c>), or the
    /// machine account on Windows. A ticket for any service whose key the keytab holds is accepted, as with
    /// <c>GSSAPIStrictAcceptorCheck no</c> of <c>sshd</c>, so give the server a keytab with its <c>host/</c> keys only: whoever holds
    /// another of those keys, a web server's say, can otherwise pose as the users of that service. Delegated credentials are
    /// neither kept nor passed to sessions. A Windows server names principals <c>DOMAIN\user</c>, which this refuses; map them with
    /// the other overload.</remarks>
    /// <param name="realms">At least one realm, compared as written; by convention in capitals.</param>
    /// <exception cref="PlatformNotSupportedException">The system has no Kerberos, or its library is missing.</exception>
    public static ISshAuthenticator Kerberos(params string[] realms)
    {
        ArgumentNullException.ThrowIfNull(realms);
        if (realms.Length == 0 || realms.Any(static r => string.IsNullOrEmpty(r) || r.Contains('@')))
        {
            throw new ArgumentException("Name at least one realm, without '@'.", nameof(realms));
        }

        string[] trusted = [.. realms];
        return Kerberos((attempt, _) =>
        {
            string user = attempt.UserName;

            // A name holding a separator of principal names could spell another principal.
            bool plain = user.Length > 0 && user.AsSpan().IndexOfAny('@', '/', '\\') < 0;
            bool match = plain && trusted.Any(realm => attempt.PrincipalName == $"{user}@{realm}");
            return ValueTask.FromResult(match ? new SshPrincipal(user) : null);
        });
    }

    /// <summary>Kerberos logins (<c>gssapi-with-mic</c>) where the application decides which principal may log in as which user.
    /// The attempt's <see cref="SshGssapiAttempt.PrincipalName"/> is proved and its MIC verified; the
    /// <see cref="SshAuthenticationAttempt.UserName"/> is only what the client asked for. Return null to refuse. Check the realm: a
    /// KDC that trusts other realms lets their principals get here.</summary>
    /// <remarks>For the server's keys see the other overload.</remarks>
    /// <exception cref="PlatformNotSupportedException">The system has no Kerberos, or its library is missing.</exception>
    public static ISshAuthenticator Kerberos(Func<SshGssapiAttempt, CancellationToken, ValueTask<SshPrincipal?>> authorize)
    {
        ArgumentNullException.ThrowIfNull(authorize);
        Gss.EnsureAvailable();
        return new KerberosAuthenticator(authorize);
    }

    /// <summary>Refuses the keys and certificates that a file revokes, before <paramref name="authenticator"/> sees them: what
    /// <c>RevokedKeys</c> (sshd_config(5)) does. It applies to public key, certificate and host-based logins, whoever checks
    /// them; other methods pass through untouched. The file is a key revocation list (KRL) or public keys, one a line. A
    /// certificate is refused when its key, its authority's key, its serial number or its key ID is revoked.</summary>
    /// <remarks>While the file is missing, cannot be read, is over 32 MiB or is not wholly understood, every such login is
    /// refused. It is read for every attempt and parsed only when its content has changed. Replace it by renaming a new file
    /// over it: a list rewritten in place is, while it is written, empty or cut short, and what it lacks can log in. Sessions already open are not ended.</remarks>
    /// <param name="path">The file, used as written.</param>
    /// <param name="authenticator">Who decides about keys that are not revoked.</param>
    /// <param name="unreadable">Told why the file cannot be used: once when this is called, if it already cannot, and then each
    /// time the reason changes.</param>
    public static ISshAuthenticator RevokedKeys(string path, ISshAuthenticator authenticator, Action<string>? unreadable = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(authenticator);
        return new RevocationAuthenticator(path, authenticator, unreadable);
    }

    /// <summary>Offers the methods of all of them; the first that does not refuse an attempt decides it. An exception from one refuses
    /// the attempt.</summary>
    public static ISshAuthenticator Any(params ISshAuthenticator[] authenticators)
    {
        ArgumentNullException.ThrowIfNull(authenticators);
        return new AnyAuthenticator([.. authenticators]);
    }

    internal const byte UserPresent = 0x01;
    internal const byte UserVerified = 0x04;

    // Whether a security key signature shows what is required of its user. A query carries no signature yet. Without flags from the
    // core, presence has been enforced there and verification cannot be known.
    internal static bool SatisfiesUserChecks(SshPublicKeyAttempt attempt, bool touchWaived, bool verificationRequired)
    {
        if (!attempt.IsSignatureVerified || !UserCertificate.IsSecurityKey(attempt.PublicKey))
        {
            return true;
        }

        byte? flags = attempt.SecurityKeyFlags;
        return (touchWaived || flags is null || (flags & UserPresent) != 0)
            && (!verificationRequired || (flags is not null && (flags & UserVerified) != 0));
    }

    // RequiredRSASize of sshd_config(5): shorter RSA keys are never accepted.
    internal static bool IsStrongEnough(SshPublicKey key) => key.Type != SshKeyType.Rsa || key.KeySizeBits >= 1024;

    internal static IPAddress? AddressOf(SshAuthenticationAttempt attempt) => (attempt.RemoteEndPoint as IPEndPoint)?.Address;

    private sealed class KerberosAuthenticator(Func<SshGssapiAttempt, CancellationToken, ValueTask<SshPrincipal?>> authorize) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["gssapi-with-mic"];

        public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            SshPrincipal? principal = attempt is SshGssapiAttempt gssapi
                ? await authorize(gssapi, cancellationToken).ConfigureAwait(false)
                : null;
            return principal is null ? SshAuthenticationResult.Reject : SshAuthenticationResult.Accept(principal);
        }
    }

    private sealed class PasswordAuthenticator(Func<string, ReadOnlyMemory<byte>, CancellationToken, ValueTask<SshPrincipal?>> verify) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["password"];

        public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            if (attempt is not SshPasswordAttempt { NewPassword: null } password)
            {
                return SshAuthenticationResult.Reject;
            }

            SshPrincipal? principal = await verify(password.UserName, password.Password, cancellationToken).ConfigureAwait(false);
            return principal is null ? SshAuthenticationResult.Reject : SshAuthenticationResult.Accept(principal);
        }
    }

    private sealed class CertificateAuthorityAuthenticator(ImmutableArray<SshPublicKey> authorities, Func<SshCertificate, bool>? isRevoked) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["publickey"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            if (attempt is SshPublicKeyAttempt { Certificate: { } certificate } offered && offered.UserName.Length > 0
                && IsStrongEnough(offered.PublicKey) && certificate.PublicKey.Equals(offered.PublicKey))
            {
                foreach (SshPublicKey authority in authorities)
                {
                    if (IsStrongEnough(authority)
                        && UserCertificate.Check(certificate, authority, [offered.UserName], AddressOf(offered), DateTimeOffset.UtcNow) is { } restriction
                        && SatisfiesUserChecks(offered, touchWaived: false, UserCertificate.RequiresVerification(certificate))
                        && isRevoked?.Invoke(certificate) != true)
                    {
                        return ValueTask.FromResult(SshAuthenticationResult.Accept(new SshPrincipal(offered.UserName), restriction));
                    }
                }
            }

            return ValueTask.FromResult(SshAuthenticationResult.Reject);
        }
    }

    private sealed class RevocationAuthenticator : ISshAuthenticator
    {
        private readonly RevocationFile _file;
        private readonly ISshAuthenticator _inner;
        private readonly Action<string>? _unreadable;
        private string? _reported;

        public RevocationAuthenticator(string path, ISshAuthenticator inner, Action<string>? unreadable)
        {
            _file = new RevocationFile(path);
            _inner = inner;
            _unreadable = unreadable;
            Load();
        }

        public ImmutableArray<string> Methods => _inner.Methods;

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            (SshPublicKey? key, SshCertificate? certificate) = attempt switch
            {
                SshPublicKeyAttempt offered => (offered.PublicKey, offered.Certificate),
                SshHostBasedAttempt host => (host.HostKey, host.HostCertificate),
                _ => (null, null),
            };

            return key is not null && (Load() is not { } list || list.Find(key, certificate) is not null)
                ? ValueTask.FromResult(SshAuthenticationResult.Reject)
                : _inner.AuthenticateAsync(attempt, cancellationToken);
        }

        private RevocationList? Load()
        {
            try
            {
                RevocationList list = _file.Load();
                Volatile.Write(ref _reported, null);
                return list;
            }
            catch (RevocationFileException e)
            {
                string why = e.Line > 0 ? $"{_file.Path}:{e.Line}: {e.Message}" : $"{_file.Path}: {e.Message}";
                if (Interlocked.Exchange(ref _reported, why) != why)
                {
                    _unreadable?.Invoke(why);
                }

                return null;
            }
        }
    }

    private sealed class AnyAuthenticator(ImmutableArray<ISshAuthenticator> authenticators) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => [.. authenticators.SelectMany(a => a.Methods).Distinct(StringComparer.Ordinal)];

        public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            // "none" is never advertised, so every authenticator hears of it.
            string? method = attempt is SshNoneAttempt ? null : SshAuthenticationMethods.NameOf(attempt);
            foreach (ISshAuthenticator authenticator in authenticators)
            {
                if (method is null || authenticator.Methods.Contains(method))
                {
                    SshAuthenticationResult result = await authenticator.AuthenticateAsync(attempt, cancellationToken).ConfigureAwait(false);
                    if (result is not SshAuthenticationRejected)
                    {
                        return result;
                    }
                }
            }

            return SshAuthenticationResult.Reject;
        }
    }
}

/// <summary>Method names of RFC 4252 and its extensions.</summary>
internal static class SshAuthenticationMethods
{
    public static string NameOf(SshAuthenticationAttempt attempt) => attempt switch
    {
        SshNoneAttempt => "none",
        SshPasswordAttempt => "password",
        SshPublicKeyAttempt => "publickey",
        SshKeyboardInteractiveAttempt => "keyboard-interactive",
        SshHostBasedAttempt => "hostbased",
        SshGssapiAttempt => "gssapi-with-mic",
        _ => "unknown",
    };
}
