using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh;

/// <summary>The server's host key was not trusted. No credential has been sent when this is raised.</summary>
public abstract class SshHostKeyException : SshException
{
    private protected SshHostKeyException(string host, int port, SshPublicKey hostKey, string message)
        : base(message)
    {
        Host = host;
        Port = port;
        HostKey = hostKey;
    }

    /// <summary>The host name the caller asked for.</summary>
    public string Host { get; }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>The key the server presented.</summary>
    public SshPublicKey HostKey { get; }

    /// <summary>The <c>SHA256:</c> fingerprint of <see cref="HostKey"/>.</summary>
    public string Fingerprint => HostKey.Fingerprint;
}

/// <summary>Nothing trusted says which key this host should have. Pin the key or accept new keys explicitly.</summary>
public sealed class SshHostKeyUnknownException : SshHostKeyException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="host">The host name asked for.</param>
    /// <param name="port">The port.</param>
    /// <param name="hostKey">The key presented.</param>
    /// <param name="certificateAuthorityEntry">Where a certificate authority is trusted for the host, when the server sent a
    /// plain key instead of a certificate; otherwise null.</param>
    public SshHostKeyUnknownException(string host, int port, SshPublicKey hostKey, string? certificateAuthorityEntry = null)
        : base(host, port, hostKey, Describe(host, port, hostKey, certificateAuthorityEntry))
    {
        CertificateAuthorityEntry = certificateAuthorityEntry;
    }

    /// <summary>Where the certificate authority for the host is, or null.</summary>
    public string? CertificateAuthorityEntry { get; }

    private static string Describe(string host, int port, SshPublicKey hostKey, string? authority)
    {
        ArgumentNullException.ThrowIfNull(hostKey);
        string pin = $"pin it with SshHostKeyVerifiers.Fingerprint(\"{hostKey.Fingerprint}\")";
        string fix = authority is null
            ? $"{pin}, add it to known_hosts, or opt in to SshHostKeyVerifiers.AcceptNew()."
            : $"{pin} or add it to known_hosts. A certificate authority is trusted for this host ({authority}), but the server sent no certificate, so AcceptNew() does not record the key.";
        return $"The host key of {host}:{port} is unknown ({hostKey.TypeName} {hostKey.Fingerprint}). After checking the fingerprint, {fix}";
    }
}

/// <summary>The host presented a key that differs from the trusted one, or a revoked key. The one-line API offers no way to continue.</summary>
public sealed class SshHostKeyMismatchException : SshHostKeyException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="host">The host name asked for.</param>
    /// <param name="port">The port.</param>
    /// <param name="hostKey">The key presented.</param>
    /// <param name="revoked">True when the key is marked revoked.</param>
    /// <param name="trustedEntry">Where the conflicting entry is (for example a file and line), or null.</param>
    /// <param name="certificateProblem">Why the host's certificate was refused, or null when a key was refused.</param>
    public SshHostKeyMismatchException(
        string host, int port, SshPublicKey hostKey, bool revoked, string? trustedEntry, string? certificateProblem = null)
        : base(host, port, hostKey, Describe(host, port, hostKey, revoked, trustedEntry, certificateProblem))
    {
        Revoked = revoked;
        TrustedEntry = trustedEntry;
        CertificateProblem = certificateProblem;
    }

    /// <summary>True when the key is marked revoked.</summary>
    public bool Revoked { get; }

    /// <summary>Where the conflicting entry is, or null.</summary>
    public string? TrustedEntry { get; }

    /// <summary>Why the host's certificate was refused, or null. <see cref="TrustedEntry"/> then names the certificate
    /// authority, which is not what is wrong.</summary>
    public string? CertificateProblem { get; }

    private static string Describe(string host, int port, SshPublicKey hostKey, bool revoked, string? entry, string? certificateProblem)
    {
        ArgumentNullException.ThrowIfNull(hostKey);
        if (revoked)
        {
            string listed = entry is null ? string.Empty : $" Listed at: {entry}.";
            return $"The host key of {host}:{port} is revoked ({hostKey.TypeName} {hostKey.Fingerprint}). Someone may hold the private key: "
                + $"do not connect until the host has a new one.{listed}";
        }

        if (certificateProblem is not null)
        {
            string authority = entry is null ? string.Empty : $" The authority trusted for the host: {entry}.";
            return $"The host certificate of {host}:{port} was refused: {certificateProblem} ({hostKey.TypeName} {hostKey.Fingerprint}). "
                + $"Someone may be intercepting the connection. Ask the host's owner for a valid certificate, and keep the authority's entry.{authority}";
        }

        string where = entry is null ? string.Empty : $" Conflicting entry: {entry}.";
        return $"The host key of {host}:{port} does not match the trusted key ({hostKey.TypeName} {hostKey.Fingerprint}). Someone may be intercepting the connection. "
            + $"If the host was really re-keyed, remove the old entry after confirming the new fingerprint out of band.{where}";
    }
}

/// <summary>The server's RSA host key is smaller than the connection accepts.</summary>
public sealed class SshHostKeyTooSmallException : SshHostKeyException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="host">The host.</param>
    /// <param name="port">The port.</param>
    /// <param name="hostKey">The key presented.</param>
    /// <param name="requiredBits">The smallest size accepted.</param>
    public SshHostKeyTooSmallException(string host, int port, SshPublicKey hostKey, int requiredBits)
        : base(host, port, hostKey, $"The RSA host key of {host}:{port} has {hostKey?.KeySizeBits} bits and {requiredBits} are required. Give the server a larger key, or lower RequiredRSASize (SshClientSettings.MinimumRsaKeyBits), which cannot go under 1024.")
    {
        RequiredBits = requiredBits;
    }

    /// <summary>The smallest size accepted.</summary>
    public int RequiredBits { get; }
}
