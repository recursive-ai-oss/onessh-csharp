using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneSsh.Server;

/// <summary>The cost of the password hash an <see cref="SshPasswordList"/> uses, Argon2id (RFC 9106). The defaults are its second
/// recommended option: 64 MiB, 3 passes, 4 lanes.</summary>
public sealed record SshPasswordHashParameters
{
    /// <summary>Memory per verification in KiB. Default 65536.</summary>
    public int MemoryKiB { get; init; } = 64 * 1024;

    /// <summary>Passes over the memory. Default 3.</summary>
    public int Passes { get; init; } = 3;

    /// <summary>Lanes. Default 4.</summary>
    public int Parallelism { get; init; } = 4;

    /// <summary>The most verifications computed at once; others wait. It bounds the memory unauthenticated clients can make the
    /// server use. Default 4.</summary>
    public int MaxConcurrentVerifications { get; init; } = 4;
}

/// <summary>
/// An in-memory user list that authenticates by password. It keeps Argon2id verifiers, never passwords, and refusing an unknown user
/// costs the same work as refusing a wrong password. Requests to change a password are refused. Safe to use from any thread.
/// </summary>
public sealed class SshPasswordList : ISshAuthenticator, IDisposable
{
    /// <summary>The longest password accepted, in bytes.</summary>
    public const int MaxPasswordBytes = 4096;

    private const int SaltLength = 16;
    private const int TagLength = 32;

    private readonly ConcurrentDictionary<string, string> _verifiers = new(StringComparer.Ordinal);
    private readonly SshPasswordHashParameters _parameters;
    private readonly SemaphoreSlim _gate;
    private readonly string _nobody;

    /// <summary>Creates an empty list.</summary>
    public SshPasswordList(SshPasswordHashParameters? parameters = null)
    {
        _parameters = parameters ?? new SshPasswordHashParameters();
        ArgumentOutOfRangeException.ThrowIfLessThan(_parameters.MaxConcurrentVerifications, 1, nameof(parameters));
        _gate = new SemaphoreSlim(_parameters.MaxConcurrentVerifications);

        // What an unknown user is checked against: random salt and tag, so nothing matches it.
        _nobody = Argon2Phc.Format(new Argon2PhcHash(
            Argon2Type.Argon2id,
            _parameters.MemoryKiB,
            _parameters.Passes,
            _parameters.Parallelism,
            RandomNumberGenerator.GetBytes(SaltLength),
            RandomNumberGenerator.GetBytes(TagLength)));
    }

    /// <inheritdoc/>
    public ImmutableArray<string> Methods => ["password"];

    /// <summary>Adds or replaces a user, hashing the UTF-8 password now. The caller still owns <paramref name="password"/> and should
    /// wipe it.</summary>
    /// <exception cref="ArgumentException">The name is empty or the password is longer than <see cref="MaxPasswordBytes"/>.</exception>
    public SshPasswordList Add(string userName, ReadOnlySpan<byte> password)
    {
        ArgumentException.ThrowIfNullOrEmpty(userName);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(password.Length, MaxPasswordBytes, nameof(password));
        _verifiers[userName] = Argon2Phc.Hash(
            Argon2Type.Argon2id, password, _parameters.MemoryKiB, _parameters.Passes, _parameters.Parallelism, SaltLength, TagLength);
        return this;
    }

    /// <summary>The same from a string. A string cannot be wiped; prefer the bytes where you can.</summary>
    public SshPasswordList Add(string userName, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        byte[] bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return Add(userName, (ReadOnlySpan<byte>)bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Adds or replaces a user from a stored Argon2 PHC string. It must be Argon2id with this list's memory, passes, lanes
    /// and a 32-byte tag, so that every user costs the same.</summary>
    /// <exception cref="ArgumentException">The verifier has other parameters.</exception>
    /// <exception cref="Argon2PhcFormatException">The string is malformed.</exception>
    public SshPasswordList AddVerifier(string userName, string verifier)
    {
        ArgumentException.ThrowIfNullOrEmpty(userName);
        Argon2PhcHash parsed = Argon2Phc.Parse(verifier);
        if (parsed.Type != Argon2Type.Argon2id || parsed.MemoryKiB != _parameters.MemoryKiB || parsed.Passes != _parameters.Passes
            || parsed.Parallelism != _parameters.Parallelism || parsed.Salt.Length != SaltLength || parsed.Hash.Length != TagLength)
        {
            throw new ArgumentException("The verifier's parameters differ from this list's.", nameof(verifier));
        }

        _verifiers[userName] = verifier;
        return this;
    }

    /// <inheritdoc/>
    public void Dispose() => _gate.Dispose();

    /// <summary>Removes a user; true when there was one.</summary>
    public bool Remove(string userName) => _verifiers.TryRemove(userName, out _);

    /// <inheritdoc/>
    public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        if (attempt is not SshPasswordAttempt { NewPassword: null } offered || offered.Password.Length > MaxPasswordBytes)
        {
            return SshAuthenticationResult.Reject;
        }

        // A copy, because the attempt's bytes are wiped as soon as it is answered and this may still be hashing.
        byte[] password = offered.Password.ToArray();
        try
        {
            bool known = _verifiers.TryGetValue(offered.UserName, out string? verifier);
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                bool matches = await Task.Run(() => Argon2Phc.Verify(password, verifier ?? _nobody), CancellationToken.None).ConfigureAwait(false);
                return matches && known && offered.UserName.Length > 0
                    ? SshAuthenticationResult.Accept(new SshPrincipal(offered.UserName))
                    : SshAuthenticationResult.Reject;
            }
            finally
            {
                _gate.Release();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }
}
