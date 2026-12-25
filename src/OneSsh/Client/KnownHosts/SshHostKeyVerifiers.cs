using System.Collections.Immutable;
using System.Linq;
using System.Runtime.Versioning;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The built-in host key verifiers.</summary>
public static class SshHostKeyVerifiers
{
    /// <summary>Trusts only the key with this <c>SHA256:</c> fingerprint; any other key is a mismatch. In
    /// <see cref="Combine"/>, several pins mean any one of them.</summary>
    /// <remarks>A fingerprint does not say what type of key it is of, and a server may hold several. When the key it presents first
    /// does not match, <see cref="SshConnection.ConnectAsync(SshClientSettings, CancellationToken)"/> connects again, asking for
    /// each other type in turn, and accepts only the pinned key; otherwise the first mismatch is thrown. A connection over a
    /// stream the caller opened cannot be made again, so there the server's first choice has to be the pinned key.</remarks>
    /// <param name="sha256Fingerprint">The fingerprint as <c>ssh-keygen -l</c> prints it, <c>SHA256:</c> and unpadded
    /// base64.</param>
    /// <exception cref="ArgumentException">It is not a SHA-256 fingerprint.</exception>
    public static ISshHostKeyVerifier Fingerprint(string sha256Fingerprint)
    {
        ArgumentNullException.ThrowIfNull(sha256Fingerprint);
        string value = sha256Fingerprint.TrimEnd('=');
        Span<byte> digest = stackalloc byte[33]; // Fixed bound: a SHA-256 digest is 32 bytes.
        if (!value.StartsWith("SHA256:", StringComparison.Ordinal)
            || !Convert.TryFromBase64String(value[7..] + "=", digest, out int length) || length != 32)
        {
            throw new ArgumentException("Expected a fingerprint of the form SHA256:base64.", nameof(sha256Fingerprint));
        }

        return new PinVerifier(key => key.Fingerprint == value, value, []);
    }

    /// <summary>Trusts only this key; any other key is a mismatch. In <see cref="Combine"/>, several pins mean any one of
    /// them.</summary>
    public static ISshHostKeyVerifier PublicKey(SshPublicKey hostKey)
    {
        ArgumentNullException.ThrowIfNull(hostKey);
        return new PinVerifier(hostKey.Equals, hostKey.Fingerprint, HostKeyAlgorithmNames.ForKeyType(hostKey.TypeName));
    }

    /// <summary>Strict <c>known_hosts</c> checking against these files, never writing. With none given, the user's
    /// (<c>~/.ssh/known_hosts</c>, <c>known_hosts2</c>) and the system's files. The files are read at each verification; one
    /// that does not exist is empty, and one that cannot be read fails the verification with the I/O error. Host key rotation
    /// is not recorded; see <see cref="KnownHostsUpdating"/>.</summary>
    [UnsupportedOSPlatform("browser")]
    public static ISshHostKeyVerifier KnownHosts(params string[] paths)
    {
        BrowserGuard.ThrowIfBrowser("known_hosts files are not used in a browser; pin the host key or use a callback (SshHostKeyVerifiers).");
        ArgumentNullException.ThrowIfNull(paths);
        return new KnownHostsVerifier(paths.Length == 0 ? DefaultPaths() : [.. paths], update: false);
    }

    /// <summary>Like <see cref="KnownHosts"/>, and follows host key rotation as <c>UpdateHostKeys</c> does: keys the server
    /// proves it holds are added to the first file, and keys it no longer has are removed from it, when that file holds the key
    /// that authenticated the server. An unknown key is still refused.</summary>
    [UnsupportedOSPlatform("browser")]
    public static ISshHostKeyVerifier KnownHostsUpdating(params string[] paths)
    {
        BrowserGuard.ThrowIfBrowser("known_hosts files are not used in a browser; pin the host key or use a callback (SshHostKeyVerifiers).");
        ArgumentNullException.ThrowIfNull(paths);
        return new KnownHostsVerifier(paths.Length == 0 ? DefaultPaths() : [.. paths], update: true);
    }

    /// <summary>Like <see cref="KnownHosts"/>, but records the key of a host that no line names yet, with a key of any type or
    /// with a certificate authority. A changed or revoked key is still refused. A certified key is recorded as a plain key.
    /// Host key rotation (<c>UpdateHostKeys</c>) is applied to the file written, but not on the connection that first recorded
    /// the host.</summary>
    /// <param name="knownHostsPath">The only file read and written. Null: the files <see cref="KnownHosts"/> reads by default,
    /// writing to <c>~/.ssh/known_hosts</c>.</param>
    /// <param name="hashHostNames">Record names hashed. Default false.</param>
    /// <remarks>A failure to write fails the verification with the I/O error, so that a key is never accepted without being
    /// remembered.</remarks>
    [UnsupportedOSPlatform("browser")]
    public static ISshHostKeyVerifier AcceptNew(string? knownHostsPath = null, bool hashHostNames = false)
    {
        BrowserGuard.ThrowIfBrowser("known_hosts files are not used in a browser; pin the host key or use a callback (SshHostKeyVerifiers).");
        ImmutableArray<string> paths = knownHostsPath is null ? DefaultPaths() : [knownHostsPath];
        if (knownHostsPath is null && paths.Length < 4)
        {
            throw new InvalidOperationException("There is no home directory to write known_hosts in. Give a path.");
        }

        return new AcceptNewVerifier(paths, hashHostNames);
    }

    // As KnownHosts, for the files a configuration names: with none, nothing is read and every host is unknown.
    internal static ISshHostKeyVerifier KnownHostsFrom(ImmutableArray<string> files, KnownHostsCommand? command = null) =>
        new KnownHostsVerifier(files, update: false) { Command = command };

    // As AcceptNew, with the files a configuration names: the first user file is written. With none, a new key is accepted and
    // not recorded, as ssh does.
    internal static ISshHostKeyVerifier AcceptNewFrom(
        ImmutableArray<string> userFiles, ImmutableArray<string> systemFiles, bool hash, bool update = true,
        KnownHostsCommand? command = null) =>
        new AcceptNewVerifier([.. userFiles.IsEmpty ? ["/dev/null"] : userFiles, .. systemFiles], hash, update) { Command = command };

    /// <summary>Trusts host certificates signed by these authorities, for any host named among the certificate's principals.
    /// A certificate from one of them that is expired, for another name, or has a critical option is a mismatch. A plain key,
    /// or another authority's certificate, is unknown.</summary>
    public static ISshHostKeyVerifier CertificateAuthorities(params SshPublicKey[] authorities)
    {
        ArgumentNullException.ThrowIfNull(authorities);
        if (authorities.Length == 0 || Array.IndexOf(authorities, null) >= 0)
        {
            throw new ArgumentException("Give at least one authority.", nameof(authorities));
        }

        return new AuthorityVerifier([.. authorities]);
    }

    /// <summary>Asks the application. The key has been proved; a certificate has not been checked.
    /// Return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</summary>
    public static ISshHostKeyVerifier Callback(Func<SshHostKeyContext, CancellationToken, ValueTask<SshHostKeyDecision>> verify)
    {
        ArgumentNullException.ThrowIfNull(verify);
        return new CallbackVerifier(verify);
    }

    /// <summary>Trusted if any says so, unless any says revoked or mismatch; revoked wins over mismatch. Pins given by
    /// <see cref="Fingerprint"/> and <see cref="PublicKey"/> count together as one: any of them matching is enough.
    /// <see cref="AcceptNew"/> records a key only when the combined answer is trust and no other part vouches for it, so that
    /// a host known by its certificate or a pin is not also tied to today's key.</summary>
    public static ISshHostKeyVerifier Combine(params ISshHostKeyVerifier[] verifiers)
    {
        ArgumentNullException.ThrowIfNull(verifiers);
        if (verifiers.Length == 0 || Array.IndexOf(verifiers, null) >= 0)
        {
            throw new ArgumentException("Give at least one verifier.", nameof(verifiers));
        }

        return new CombinedVerifier([.. verifiers.SelectMany(v => v is CombinedVerifier c ? c.Parts : [v])]);
    }

    /// <summary>Trusts every key. Insecure: anyone on the network can impersonate the server and receive your password. For
    /// throwaway test setups only.</summary>
    public static ISshHostKeyVerifier AcceptAnyInsecure() =>
        new CallbackVerifier((_, _) => new(new SshHostKeyDecision(SshHostKeyStatus.Trusted)));

    /// <summary>The host key algorithms to put in the key exchange offer for a host: those for keys and authorities the
    /// verifier already trusts come first, so that a server with several keys is asked for the one on record. Call it before
    /// the key exchange.</summary>
    /// <param name="verifier">The verifier that will judge the key.</param>
    /// <param name="host">The host name, as given to <see cref="SshHostKeyContext"/>.</param>
    /// <param name="port">The port.</param>
    /// <param name="offered">The configured algorithms, preferred first. Nothing is added or removed; the order within each
    /// group is kept.</param>
    public static ImmutableArray<string> OrderHostKeyAlgorithms(
        ISshHostKeyVerifier verifier, string host, int port, ImmutableArray<string> offered)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(host);
        IReadOnlyList<string> preferred = verifier.PreferredAlgorithms(host, port);
        return preferred.Count == 0 ? offered : [.. offered.Where(preferred.Contains), .. offered.Where(a => !preferred.Contains(a))];
    }

    private static ImmutableArray<string> DefaultPaths()
    {
        // Without a home directory there are no user files: a relative path would read them from wherever the process runs.
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
        string user = Path.Combine(home, ".ssh");
        string system = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh")
            : "/etc/ssh";
        ImmutableArray<string> systemFiles = [Path.Combine(system, "ssh_known_hosts"), Path.Combine(system, "ssh_known_hosts2")];
        return home.Length == 0
            ? systemFiles
            : [Path.Combine(user, "known_hosts"), Path.Combine(user, "known_hosts2"), .. systemFiles];
    }

    // A pin that cannot say which host key algorithm to ask for.
    internal static bool HasUntypedPin(ISshHostKeyVerifier verifier) => verifier switch
    {
        PinVerifier pin => pin.PreferredAlgorithms("", 0).Count == 0,
        CombinedVerifier combined => combined.Parts.Any(HasUntypedPin),
        _ => false,
    };

    private sealed class PinVerifier(Func<SshPublicKey, bool> matches, string fingerprint, IReadOnlyList<string> algorithms) : ISshHostKeyVerifier
    {
        public bool Matches(SshPublicKey key) => matches(key);

        public string Description => $"the pinned key {fingerprint}";

        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            return new(Matches(context.HostKey)
                ? new SshHostKeyDecision(SshHostKeyStatus.Trusted)
                : new SshHostKeyDecision(SshHostKeyStatus.Mismatch, Description));
        }

        public IReadOnlyList<string> PreferredAlgorithms(string host, int port) => algorithms;
    }

    private sealed class AuthorityVerifier(ImmutableArray<SshPublicKey> authorities) : ISshHostKeyVerifier
    {
        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            if (context.Certificate is not { } certificate || !authorities.Contains(certificate.SignatureKey))
            {
                return new(new SshHostKeyDecision(SshHostKeyStatus.Unknown));
            }

            string? problem = HostCertificateCheck.Problem(context, certificate);
            return new(problem is null
                ? new SshHostKeyDecision(SshHostKeyStatus.Trusted)
                : new SshHostKeyDecision(SshHostKeyStatus.Mismatch) { CertificateProblem = problem });
        }

        public IReadOnlyList<string> PreferredAlgorithms(string host, int port) => HostKeyAlgorithmNames.Certificates;
    }

    private sealed class CallbackVerifier(Func<SshHostKeyContext, CancellationToken, ValueTask<SshHostKeyDecision>> verify) : ISshHostKeyVerifier
    {
        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) =>
            verify(context, cancellationToken);
    }

    internal class KnownHostsVerifier(ImmutableArray<string> paths, bool update) : ISshHostKeyVerifier
    {
        // ssh_config(5) KnownHostsCommand: lines in addition to the files', and what it said for the order of algorithms.
        private List<SshKnownHostEntry> _order = [];

        internal KnownHostsCommand? Command { get; init; }

        internal async ValueTask PrepareOrderAsync(string host, int port, CancellationToken cancellationToken) =>
            _order = Command is null ? [] : await Command.RunAsync("ORDER", host, port, key: null, cancellationToken).ConfigureAwait(false);

        internal async ValueTask<List<SshKnownHostEntry>> ReadAsync(
            SshHostKeyContext context, string reason, CancellationToken cancellationToken)
        {
            List<SshKnownHostEntry> entries = ReadAll();
            if (Command is not null)
            {
                entries.AddRange(await Command.RunAsync(reason, context.Host, context.Port, context.HostKey, cancellationToken).ConfigureAwait(false));
            }

            return entries;
        }

        internal ImmutableArray<string> Paths => paths;

        public virtual async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            return KnownHostsEvaluator.Evaluate(await ReadAsync(context, "HOSTNAME", cancellationToken).ConfigureAwait(false), context).Decision;
        }

        public IReadOnlyList<string> PreferredAlgorithms(string host, int port)
        {
            ArgumentNullException.ThrowIfNull(host);
            string name = KnownHostName.Format(host, port);
            string bare = host.ToLowerInvariant();
            List<SshKnownHostEntry> entries = [.. ReadAll(), .. _order];
            var keys = entries.Where(e => e.Marker == SshKnownHostMarker.None && e.MatchesName(name)).ToList();
            if (keys.Count == 0)
            {
                keys = [.. entries.Where(e => e.Marker == SshKnownHostMarker.None && e.MatchesName(bare))];
            }

            var preferred = keys.SelectMany(e => HostKeyAlgorithmNames.ForKeyType(e.KeyType)).ToList();
            if (entries.Any(e => e.Marker == SshKnownHostMarker.CertificateAuthority && (e.MatchesName(name) || e.MatchesName(bare))))
            {
                preferred.AddRange(HostKeyAlgorithmNames.Certificates);
            }

            return [.. preferred.Distinct()];
        }

        public ValueTask<bool> WantsHostKeyProofAsync(
            SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(announced);
            cancellationToken.ThrowIfCancellationRequested();
            return new(MayRecord(context) && Rotate(KnownHostsFile.Read(paths[0]), OtherEntries(), context, announced) is not null);
        }

        public async ValueTask UpdateHostKeysAsync(
            SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(hostKeys);
            if (MayRecord(context))
            {
                List<SshKnownHostEntry> others = OtherEntries();
                if (Command is not null)
                {
                    // Run before the lock is taken: it may take long.
                    others.AddRange(await Command.RunAsync("HOSTNAME", context.Host, context.Port, context.HostKey, cancellationToken).ConfigureAwait(false));
                }

                await KnownHostsFile.UpdateAsync(paths[0], content => Rotate(content, others, context, hostKeys), cancellationToken).ConfigureAwait(false);
            }
        }

        protected List<SshKnownHostEntry> ReadAll() => [.. paths.SelectMany(SshKnownHosts.Read)];

        // The files after the first, which is the one written. A writer reads them before it takes the writers' lock: one of
        // them may be that same file under another spelling or a link, and on Windows reading it waits for the lock.
        protected List<SshKnownHostEntry> OtherEntries() => [.. paths.Skip(1).SelectMany(SshKnownHosts.Read)];

        private bool MayRecord(SshHostKeyContext context) => update && context.Certificate is null && !context.NewlyRecorded.Value;

        private byte[]? Rotate(byte[] content, List<SshKnownHostEntry> others, SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys)
        {
            // Revoked in any of the files, a key is not to be written down.
            List<SshKnownHostEntry> entries = SshKnownHosts.Parse(paths[0], content);
            if (entries.Concat(others).Any(e => e.Marker == SshKnownHostMarker.Revoked && hostKeys.Any(k => e.HasKey(k.Blob))))
            {
                return null;
            }

            SshHostKeyUpdate update = SshHostKeyRotation.Plan(entries, context.Host, context.Port, context.HostKey, hostKeys);
            if (update.IsEmpty)
            {
                return null;
            }

            // New lines are hashed when the line that vouched for the server is.
            string name = KnownHostName.Format(context.Host, context.Port);
            bool hashed = entries.Any(e => e.IsHashed && e.HasKey(context.HostKey.Blob) && e.MatchesName(name));

            HashSet<int> removed = [.. update.Remove.Select(e => e.LineNumber)];
            using var kept = new MemoryStream();
            int number = 0, start = 0;
            while (start < content.Length)
            {
                int newline = content.AsSpan(start).IndexOf((byte)'\n');
                int length = newline < 0 ? content.Length - start : newline + 1;
                if (!removed.Contains(++number))
                {
                    kept.Write(content, start, length);
                }

                start += length;
            }

            byte[] result = kept.ToArray();
            foreach (SshPublicKey key in update.Add)
            {
                result = SshKnownHosts.Append(result, context.Host, context.Port, key, hashed);
            }

            return result;
        }
    }

    // Two steps, so that Combine can ask what would happen without writing anything.
    private sealed class AcceptNewVerifier(ImmutableArray<string> paths, bool hash, bool update = true) : KnownHostsVerifier(paths, update)
    {
        public override async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            (SshHostKeyDecision decision, bool record) = await JudgeAsync(context, cancellationToken).ConfigureAwait(false);
            return record ? await RecordAsync(context, cancellationToken).ConfigureAwait(false) : decision;
        }

        public async ValueTask<(SshHostKeyDecision Decision, bool Record)> JudgeAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            KnownHostsEvaluator.Result result = KnownHostsEvaluator.Evaluate(
                await ReadAsync(context, "HOSTNAME", cancellationToken).ConfigureAwait(false), context);
            return IsNewHost(result, context)
                ? (new SshHostKeyDecision(SshHostKeyStatus.Trusted), true)
                : (result.Decision, false);
        }

        // Judges again while holding the writers' lock: of two first connections that see different keys, one is refused.
        public async ValueTask<SshHostKeyDecision> RecordAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            SshHostKeyDecision decision = default;
            List<SshKnownHostEntry> others = OtherEntries();
            await KnownHostsFile.UpdateAsync(
                Paths[0],
                content =>
                {
                    List<SshKnownHostEntry> entries = SshKnownHosts.Parse(Paths[0], content);
                    entries.AddRange(others);
                    KnownHostsEvaluator.Result result = KnownHostsEvaluator.Evaluate(entries, context);
                    bool add = IsNewHost(result, context);
                    decision = add ? new SshHostKeyDecision(SshHostKeyStatus.Trusted) : result.Decision;
                    context.NewlyRecorded.Value |= add;
                    return add ? SshKnownHosts.Append(content, context.Host, context.Port, context.HostKey, hash) : null;
                },
                cancellationToken).ConfigureAwait(false);
            return decision;
        }

        // A name that cannot be written would become a pattern or a broken line, so such a host is never new.
        private static bool IsNewHost(KnownHostsEvaluator.Result result, SshHostKeyContext context) =>
            result is { Decision.Status: SshHostKeyStatus.Unknown, HasEntry: false } && KnownHostName.IsWritable(context.Host);
    }

    private sealed class CombinedVerifier(ImmutableArray<ISshHostKeyVerifier> parts) : ISshHostKeyVerifier
    {
        public ImmutableArray<ISshHostKeyVerifier> Parts => parts;

        public async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            var answers = new List<SshHostKeyDecision>();
            bool vouched = false; // Trusted by something that knows the key, not by first use.
            var recorders = new List<AcceptNewVerifier>();
            var pins = parts.OfType<PinVerifier>().ToList();
            if (pins.Count > 0)
            {
                vouched = pins.Exists(p => p.Matches(context.HostKey));
                answers.Add(vouched
                    ? new SshHostKeyDecision(SshHostKeyStatus.Trusted)
                    : new SshHostKeyDecision(SshHostKeyStatus.Mismatch, pins[0].Description));
            }

            foreach (ISshHostKeyVerifier part in parts.Where(p => p is not PinVerifier))
            {
                if (part is AcceptNewVerifier recorder)
                {
                    (SshHostKeyDecision decision, bool record) =
                        await recorder.JudgeAsync(context, cancellationToken).ConfigureAwait(false);
                    answers.Add(decision);
                    if (record)
                    {
                        recorders.Add(recorder);
                    }
                    else
                    {
                        vouched |= decision.Status == SshHostKeyStatus.Trusted;
                    }
                }
                else
                {
                    SshHostKeyDecision answer = await part.VerifyAsync(context, cancellationToken).ConfigureAwait(false);
                    answers.Add(answer);
                    vouched |= answer.Status == SshHostKeyStatus.Trusted;
                }
            }

            SshHostKeyDecision combined = Strongest(answers);
            if (combined.Status == SshHostKeyStatus.Trusted && !vouched)
            {
                foreach (AcceptNewVerifier recorder in recorders)
                {
                    SshHostKeyDecision recorded = await recorder.RecordAsync(context, cancellationToken).ConfigureAwait(false);
                    if (recorded.Status is SshHostKeyStatus.Mismatch or SshHostKeyStatus.Revoked)
                    {
                        return recorded;
                    }
                }
            }

            return combined;
        }

        public IReadOnlyList<string> PreferredAlgorithms(string host, int port) =>
            [.. parts.SelectMany(p => p.PreferredAlgorithms(host, port)).Distinct()];

        // A host also vouched for by a pin, an authority or the application's own judgement is not this file's to rewrite.
        private bool OnlyFiles => parts.All(static p => p is KnownHostsVerifier);

        public async ValueTask<bool> WantsHostKeyProofAsync(
            SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken)
        {
            if (OnlyFiles)
            {
                foreach (ISshHostKeyVerifier part in parts)
                {
                    if (await part.WantsHostKeyProofAsync(context, announced, cancellationToken).ConfigureAwait(false))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        public async ValueTask UpdateHostKeysAsync(
            SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken)
        {
            if (!OnlyFiles)
            {
                return;
            }

            foreach (ISshHostKeyVerifier part in parts)
            {
                await part.UpdateHostKeysAsync(context, hostKeys, cancellationToken).ConfigureAwait(false);
            }
        }

        // Anything that is not one of the known verdicts counts as a refusal.
        private static SshHostKeyDecision Strongest(List<SshHostKeyDecision> answers)
        {
            static int Rank(SshHostKeyStatus status) => status switch
            {
                SshHostKeyStatus.Unknown => 0,
                SshHostKeyStatus.Trusted => 1,
                SshHostKeyStatus.Mismatch => 2,
                _ => 3,
            };

            SshHostKeyDecision best = new(SshHostKeyStatus.Unknown);
            foreach (SshHostKeyDecision answer in answers)
            {
                if (Rank(answer.Status) > Rank(best.Status)
                    // Of two refusals, the one that must not be met by changing what is trusted.
                    || (answer.Status == best.Status && answer.CertificateProblem is not null && best.CertificateProblem is null)
                    || (answer.Status == SshHostKeyStatus.Unknown && best.TrustedEntry is null))
                {
                    best = answer;
                }
            }

            return best;
        }
    }
}
