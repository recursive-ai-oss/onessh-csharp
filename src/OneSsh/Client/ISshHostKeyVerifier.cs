using System.Collections.Immutable;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>What is known about a presented host key.</summary>
public enum SshHostKeyStatus
{
    /// <summary>Trusted: continue.</summary>
    Trusted,

    /// <summary>Nothing says which key the host should have: <see cref="SshHostKeyUnknownException"/>.</summary>
    Unknown,

    /// <summary>The host should have another key: <see cref="SshHostKeyMismatchException"/>.</summary>
    Mismatch,

    /// <summary>The key is revoked: <see cref="SshHostKeyMismatchException"/>.</summary>
    Revoked,
}

/// <summary>A verifier's answer.</summary>
/// <param name="Status">The verdict.</param>
/// <param name="TrustedEntry">Where the conflicting or revoking entry is, for the error message.</param>
public readonly record struct SshHostKeyDecision(SshHostKeyStatus Status, string? TrustedEntry = null)
{
    /// <summary>Why a presented host certificate was refused, or null. The error then says so and asks for a valid certificate,
    /// instead of treating the host as having changed its key.</summary>
    public string? CertificateProblem { get; init; }

    /// <summary>The error this verdict raises, or null when the key is trusted. Any other value than the known ones
    /// refuses.</summary>
    internal SshHostKeyException? ToException(SshHostKeyContext context) => Status switch
    {
        SshHostKeyStatus.Trusted => null,
        SshHostKeyStatus.Unknown => new SshHostKeyUnknownException(context.Host, context.Port, context.HostKey, TrustedEntry),
        _ => new SshHostKeyMismatchException(
            context.Host, context.Port, context.HostKey, Status == SshHostKeyStatus.Revoked, TrustedEntry, CertificateProblem),
    };
}

/// <summary>The host key being verified.</summary>
/// <param name="Host">The host name as the caller gave it (not a resolved address).</param>
/// <param name="Port">The port.</param>
/// <param name="HostKey">The key; the certified key when a certificate was presented.</param>
/// <param name="Certificate">The host certificate, not yet checked against any authority, or null.</param>
public sealed record SshHostKeyContext(string Host, int Port, SshPublicKey HostKey, SshCertificate? Certificate)
{
    /// <summary>The time certificate validity is judged at. Null, the default: the system clock.</summary>
    public DateTimeOffset? Time { get; init; }

    /// <summary>The signature algorithms accepted from a certificate authority. Not set, the default: every one that can be
    /// verified (Ed25519, ECDSA, <c>rsa-sha2-256</c> and <c>rsa-sha2-512</c>; never <c>ssh-rsa</c>).</summary>
    public ImmutableArray<string> CertificateAuthorityAlgorithms { get; init; }

    // The address the transport reached, when this library opened the TCP connection for CheckHostIP.
    internal System.Net.IPEndPoint? Peer { get; init; }

    /// <summary>Set when this connection wrote the key down for the first time. Such a key vouches for no other one. Shared by
    /// copies of the context.</summary>
    internal System.Runtime.CompilerServices.StrongBox<bool> NewlyRecorded { get; init; } = new();
}

/// <summary>Decides whether a server's host key is trusted. The server has already proved it holds the key.</summary>
public interface ISshHostKeyVerifier
{
    /// <summary>The verdict. Only <see cref="SshHostKeyStatus.Trusted"/> lets the connection continue. One that waits for a
    /// person must return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</summary>
    ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken);

    /// <summary>Host key algorithms to prefer for this host, because a key of that kind is already trusted. Default: none.</summary>
    IReadOnlyList<string> PreferredAlgorithms(string host, int port) => [];

    /// <summary>Whether this verifier would record anything from the keys a server announced after login
    /// (<c>hostkeys-00@openssh.com</c>), none of them proved yet. True makes the client ask the server to prove it holds them
    /// and then call <see cref="UpdateHostKeysAsync"/>. A verifier that does not record keys leaves it false, the default.
    /// Not called for a server that presented a certificate.</summary>
    ValueTask<bool> WantsHostKeyProofAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken) => new(false);

    /// <summary>The server has proved it holds all of <paramref name="hostKeys"/>, after the presented key was trusted and
    /// <see cref="WantsHostKeyProofAsync"/> returned true. They are its whole set of usable keys. A persistent store may update
    /// itself; an exception changes nothing about the connection. Default: ignore.</summary>
    ValueTask UpdateHostKeysAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken) => default;
}
