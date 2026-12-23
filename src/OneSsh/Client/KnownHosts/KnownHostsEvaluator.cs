namespace RecursiveAI.OneSsh.Client;

/// <summary>What the entries of the files say about a presented key.</summary>
internal static class KnownHostsEvaluator
{
    /// <param name="Decision">The verdict.</param>
    /// <param name="HasEntry">Some line already says which key or authority this host has, so it is not a new host.</param>
    public readonly record struct Result(SshHostKeyDecision Decision, bool HasEntry);

    public static Result Evaluate(IReadOnlyList<SshKnownHostEntry> entries, SshHostKeyContext context)
    {
        string name = KnownHostName.Format(context.Host, context.Port);

        // For another port than 22 the bare name is consulted too, as ssh does: it can trust or revoke, not contradict.
        string? bare = context.Port == KnownHostName.DefaultPort ? null : context.Host.ToLowerInvariant();

        var own = new List<SshKnownHostEntry>();
        var fallback = new List<SshKnownHostEntry>();
        var authorities = new List<SshKnownHostEntry>();
        SshKnownHostEntry? revoked = null;
        foreach (SshKnownHostEntry entry in entries)
        {
            bool isOwn = entry.MatchesName(name);
            bool isBare = bare is not null && entry.MatchesName(bare);
            if (!isOwn && !isBare)
            {
                continue;
            }

            switch (entry.Marker)
            {
                case SshKnownHostMarker.Revoked:
                    if (entry.HasKey(context.HostKey.Blob)
                        || (context.Certificate is { } c && entry.HasKey(c.SignatureKey.Blob)))
                    {
                        revoked ??= entry;
                    }

                    break;
                case SshKnownHostMarker.CertificateAuthority:
                    authorities.Add(entry);
                    break;
                default:
                    (isOwn ? own : fallback).Add(entry);
                    break;
            }
        }

        bool hasEntry = own.Count > 0 || authorities.Count > 0;
        if (revoked is not null)
        {
            return new(new(SshHostKeyStatus.Revoked, revoked.Location), hasEntry);
        }

        // A host with a trusted authority that presents a certificate is judged by the certificate alone. Falling back to a
        // plain key line when the certificate is wrong would let the failure pass unnoticed.
        if (context.Certificate is { } certificate && authorities.Count > 0)
        {
            SshKnownHostEntry? signer = authorities.Find(a => a.HasKey(certificate.SignatureKey.Blob));
            string? problem = signer is null
                ? "it is signed by another authority"
                : HostCertificateCheck.Problem(context, certificate);
            return problem is null
                ? new(new(SshHostKeyStatus.Trusted), hasEntry)
                : new(new(SshHostKeyStatus.Mismatch, $"{(signer ?? authorities[0]).Location} (the host certificate was refused: {problem})"), hasEntry);
        }

        if (own.Exists(e => e.HasKey(context.HostKey.Blob)))
        {
            return new(new(SshHostKeyStatus.Trusted), hasEntry);
        }

        if (own.Count > 0)
        {
            SshKnownHostEntry conflicting = own.Find(e => e.KeyType == context.HostKey.TypeName) ?? own[0];
            return new(new(SshHostKeyStatus.Mismatch, conflicting.Location), hasEntry);
        }

        if (fallback.Exists(e => e.HasKey(context.HostKey.Blob)))
        {
            return new(new(SshHostKeyStatus.Trusted), hasEntry);
        }

        return new(new(SshHostKeyStatus.Unknown, authorities.Count > 0 ? authorities[0].Location : null), hasEntry);
    }
}
