using System.Linq;
using RecursiveAI.OneSsh.Algorithms;

namespace RecursiveAI.OneSsh;

/// <summary>The algorithm kind that failed to negotiate.</summary>
public enum SshAlgorithmCategory
{
    /// <summary>Key exchange methods.</summary>
    KeyExchange,

    /// <summary>Server host key algorithms.</summary>
    HostKey,

    /// <summary>Encryption ciphers.</summary>
    Cipher,

    /// <summary>Message authentication codes.</summary>
    Mac,

    /// <summary>Compression methods.</summary>
    Compression,

    /// <summary>User public key signature algorithms.</summary>
    PublicKey,
}

/// <summary>The two sides share no algorithm of one kind. The message names what the peer offers and how to opt in: the
/// property of <c>SshAlgorithmPreferences</c> and, for a client, the <c>ssh_config</c> line and the <c>onessh</c> option.</summary>
public sealed class SshNegotiationException : SshException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="category">The kind of algorithm.</param>
    /// <param name="ourOffer">The names this side offered.</param>
    /// <param name="peerOffer">The names the peer offered. These are untrusted text.</param>
    /// <param name="optIn">The name to add (as <c>+name</c>) that would connect, or null when no implemented algorithm matches.</param>
    public SshNegotiationException(SshAlgorithmCategory category, IReadOnlyList<string> ourOffer, IReadOnlyList<string> peerOffer, string? optIn)
        : this(category, ourOffer, peerOffer, optIn, blockedByTerrapinProtection: false)
    {
    }

    /// <summary>Creates the exception, saying whether the protection against the Terrapin attack caused it.</summary>
    /// <param name="category">The kind of algorithm.</param>
    /// <param name="ourOffer">The names this side offered.</param>
    /// <param name="peerOffer">The names the peer offered. These are untrusted text.</param>
    /// <param name="optIn">The name to add (as <c>+name</c>) that would connect, or null.</param>
    /// <param name="blockedByTerrapinProtection">True when the only common algorithms are modes that are dropped because the peer
    /// lacks strict key exchange.</param>
    public SshNegotiationException(SshAlgorithmCategory category, IReadOnlyList<string> ourOffer, IReadOnlyList<string> peerOffer, string? optIn,
        bool blockedByTerrapinProtection)
        : this(category, ourOffer, peerOffer, optIn, blockedByTerrapinProtection, advice: null, server: false, configured: null, others: [])
    {
    }

    internal SshNegotiationException(SshAlgorithmCategory category, IReadOnlyList<string> ourOffer, IReadOnlyList<string> peerOffer, string? optIn,
        bool blockedByTerrapinProtection, string? advice, bool server, SshAlgorithmPreferences? configured,
        IReadOnlyList<(SshAlgorithmCategory Category, IReadOnlyList<string> PeerOffer, string? OptIn)> others)
        : base(advice is null
            ? Describe(category, ourOffer, peerOffer, optIn, blockedByTerrapinProtection, server, configured, others)
            : $"No usable {category} algorithm. {advice}")
    {
        // Built from our own names only, never the peer's text, so that a server may log it.
        Fix = optIn is not null
            ? OptInAdvice(Named(category, optIn, others), configured, server)
            : blockedByTerrapinProtection ? "The peer lacks strict key exchange; see AllowTerrapinVulnerableModes." : null;
        BlockedByTerrapinProtection = blockedByTerrapinProtection;
        Category = category;
        OurOffer = ourOffer;
        PeerOffer = peerOffer;
        OptIn = optIn;
    }

    /// <summary>What to change, in our own words only; null when nothing would help.</summary>
    internal string? Fix { get; }

    /// <summary>The kind of algorithm.</summary>
    public SshAlgorithmCategory Category { get; }

    /// <summary>The names this side offered.</summary>
    public IReadOnlyList<string> OurOffer { get; }

    /// <summary>The names the peer offered. These are untrusted text.</summary>
    public IReadOnlyList<string> PeerOffer { get; }

    /// <summary>The name that would connect if added, or null.</summary>
    public string? OptIn { get; }

    /// <summary>True when the connection was refused because the peer lacks strict key exchange and the common algorithms are
    /// open to the Terrapin attack; <c>AllowTerrapinVulnerableModes</c> on the algorithm preferences accepts that risk.</summary>
    public bool BlockedByTerrapinProtection { get; }

    private static string Describe(SshAlgorithmCategory category, IReadOnlyList<string> ours, IReadOnlyList<string> theirs, string? optIn,
        bool blocked, bool server, SshAlgorithmPreferences? configured,
        IReadOnlyList<(SshAlgorithmCategory Category, IReadOnlyList<string> PeerOffer, string? OptIn)> others)
    {
        ArgumentNullException.ThrowIfNull(ours);
        ArgumentNullException.ThrowIfNull(theirs);
        string fix = blocked
            ? "The peer lacks strict key exchange and the only common modes are open to the Terrapin attack. To accept that risk, set AllowTerrapinVulnerableModes on the algorithm preferences."
            : optIn is null && ours.Count == 0 && OperatingSystem.IsBrowser()
            ? "Nothing is offered here because this runs in a browser, which lacks some ciphers, among them AES: none of the "
                + "algorithms of this kind in the settings works there. ChaCha20-Poly1305 does, with a version of OneCrypto that has it."
            : optIn is null
            ? "None of the peer's algorithms is available in this library."
            : OptInAdvice(Named(category, optIn, others), configured, server);

        // The other kinds that would fail next, so that one change is enough.
        foreach ((SshAlgorithmCategory other, IReadOnlyList<string> offered, _) in others)
        {
            fix += $" There is also no common {other} algorithm; the peer offers {string.Join(",", offered)}.";
        }

        // A server cannot use a host key algorithm without a key for it.
        if (server && category == SshAlgorithmCategory.HostKey && optIn is not null)
        {
            fix += " The server also needs a host key of that type.";
        }

        return $"No common {category} algorithm. Offered here: {string.Join(",", ours)}. Offered by the peer: {string.Join(",", theirs)}. {fix}";
    }

    private static List<(SshAlgorithmCategory Category, string Name)> Named(SshAlgorithmCategory category, string optIn,
        IReadOnlyList<(SshAlgorithmCategory Category, IReadOnlyList<string> PeerOffer, string? OptIn)> others) =>
        [(category, optIn), .. others.Where(static o => o.OptIn is not null).Select(static o => (o.Category, o.OptIn!))];

    // Every form given here has to work when it is copied as it stands.
    private static string OptInAdvice(List<(SshAlgorithmCategory Category, string Name)> optIns, SshAlgorithmPreferences? configured,
        bool server)
    {
        (string them, string subject, string verb) = optIns.Count == 1 ? ("it", "it", "is") : ("them", "they", "are");
        string why = optIns.Exists(static o => SshAlgorithms.IsLegacy(o.Name))
            ? $"{subject} {verb} weak and off by default" : $"the configured algorithms leave {them} out";
        SshRole role = server ? SshRole.Server : SshRole.Client;
        string settings = server ? "SshServerSettings" : "SshClientSettings";
        string add = $"To connect, add {them} ({why}): set {SshAlgorithms.AddInstruction(configured, role, [.. optIns.Select(static o => o.Name)])} in {settings}";
        if (server)
        {
            return add + ".";
        }

        var lines = new List<string>();
        var options = new List<string>();
        foreach (IGrouping<SshAlgorithmCategory, (SshAlgorithmCategory Category, string Name)> kind in optIns.GroupBy(static o => o.Category))
        {
            string names = string.Join(',', kind.Select(static o => o.Name));
            string keyword = kind.Key switch
            {
                SshAlgorithmCategory.KeyExchange => "KexAlgorithms",
                SshAlgorithmCategory.HostKey => "HostKeyAlgorithms",
                SshAlgorithmCategory.Cipher => "Ciphers",
                SshAlgorithmCategory.Mac => "MACs",
                SshAlgorithmCategory.PublicKey => "PubkeyAcceptedAlgorithms",
                _ => "Compression",
            };

            // Compression is a yes or no in ssh_config, not a list.
            bool compression = kind.Key == SshAlgorithmCategory.Compression;
            lines.Add(compression ? "\"Compression yes\"" : $"\"{keyword} +{names}\"");
            options.Add(compression ? "-o Compression=yes" : $"-o {keyword}=+{names}");
        }

        return add + $", write {string.Join(" and ", lines)} in ssh_config, or give onessh {string.Join(' ', options)}.";
    }
}
