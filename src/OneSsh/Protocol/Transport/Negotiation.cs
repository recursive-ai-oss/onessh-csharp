using System.Linq;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Cryptography;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Transport;

/// <summary>Algorithm negotiation (RFC 4253 §7.1) and the protection against the Terrapin attack when a peer does not support
/// strict key exchange.</summary>
internal static class Negotiation
{
    public const string ChaCha = "chacha20-poly1305@openssh.com";
    public const string ExtInfoClient = "ext-info-c";
    public const string ExtInfoServer = "ext-info-s";
    public const string StrictClient = "kex-strict-c";
    public const string StrictServer = "kex-strict-s";
    public const string StrictClientOpenSsh = "kex-strict-c-v00@openssh.com";
    public const string StrictServerOpenSsh = "kex-strict-s-v00@openssh.com";

    /// <summary>True when the offer holds a mode the Terrapin attack applies to.</summary>
    public static bool HasTerrapinModes(SshAlgorithmPreferences offer) =>
        offer.Ciphers.Contains(ChaCha) || (offer.Ciphers.Any(IsCbc) && offer.Macs.Any(IsEtm));

    /// <summary>Strict key exchange is on when both initial KEXINITs carry a matching marker (draft-ietf-sshm-strict-kex §3.1).</summary>
    public static bool IsStrict(KexInitMessage peer, SshRole role)
    {
        bool server = role == SshRole.Client;
        return peer.KeyExchangeAlgorithms.Contains(server ? StrictServer : StrictClient)
            || peer.KeyExchangeAlgorithms.Contains(server ? StrictServerOpenSsh : StrictClientOpenSsh);
    }

    /// <summary>Removes from an offer what may not be used with a peer that lacks strict key exchange. Encrypt-then-MAC MACs are
    /// removed only when a CBC cipher would be chosen.</summary>
    public static SshAlgorithmPreferences TerrapinSafe(SshAlgorithmPreferences offer, KexInitMessage? peer, SshRole role)
    {
        SshAlgorithmPreferences safe = offer with { Ciphers = offer.Ciphers.Remove(ChaCha) };
        bool cbc = safe.Ciphers.Any(IsCbc);
        if (cbc && peer is not null)
        {
            string? toServer = role == SshRole.Client
                ? First(safe.Ciphers, peer.EncryptionClientToServer)
                : First(peer.EncryptionClientToServer, safe.Ciphers);
            string? toClient = role == SshRole.Client
                ? First(safe.Ciphers, peer.EncryptionServerToClient)
                : First(peer.EncryptionServerToClient, safe.Ciphers);
            cbc = (toServer is not null && IsCbc(toServer)) || (toClient is not null && IsCbc(toClient));
        }

        return cbc ? safe with { Macs = safe.Macs.RemoveAll(IsEtm) } : safe;
    }

    /// <summary>The algorithms both sides arrive at.</summary>
    /// <param name="role">Which end we are.</param>
    /// <param name="ours">The KEXINIT we sent.</param>
    /// <param name="peer">The peer's.</param>
    /// <param name="configured">Our offer before any Terrapin filtering, for error messages.</param>
    /// <param name="protect">True when the peer lacks strict key exchange and the protection was not turned off.</param>
    /// <param name="strict">Recorded in the result.</param>
    /// <param name="sentWithoutPeer">Our KEXINIT went out before the peer's arrived, so nothing was left out of it.</param>
    public static SshNegotiatedAlgorithms Negotiate(SshRole role, KexInitMessage ours, KexInitMessage peer,
        SshAlgorithmPreferences configured, bool protect, bool strict, bool sentWithoutPeer = false)
    {
        KexInitMessage client = role == SshRole.Client ? ours : peer;
        KexInitMessage server = role == SshRole.Client ? peer : ours;

        // Every kind that has nothing in common is collected, so that one error can name everything that is missing.
        var missing = new List<(SshAlgorithmCategory Category, IReadOnlyList<string> Offered, IReadOnlyList<string> Theirs, string? OptIn, bool Blocked)>();
        SshAlgorithmPreferences legacy = SshAlgorithms.Legacy(role);

        string Choose(SshAlgorithmCategory category, Func<KexInitMessage, IReadOnlyList<string>> list, IReadOnlyList<string> unfiltered,
            IReadOnlyList<string> preferred, Func<string, bool>? dropped = null)
        {
            string? chosen = First(list(client).Where(static name => !IsMarker(name)), list(server));
            if (chosen is not null)
            {
                return chosen;
            }

            IReadOnlyList<string> offered = list(ours).Where(static name => !IsMarker(name)).ToArray();
            IReadOnlyList<string> theirs = list(peer).Where(static name => !IsMarker(name)).ToArray();

            // Only a name that would connect once added: of this kind, one this build runs, and not one the Terrapin protection
            // would take out again. The peer's names are untrusted. Of several, ours of highest preference is named, so that the
            // order of the peer's list cannot lead to a weaker one.
            string? optIn = preferred.Where(theirs.Contains).Concat(theirs).FirstOrDefault(name => name != "none" && !unfiltered.Contains(name)
                && SshAlgorithms.KindOf(name) == Kind(category) && SshAlgorithms.IsAvailable(name) && !(protect && dropped?.Invoke(name) == true));
            bool blocked = optIn is null && protect && First(theirs, unfiltered) is not null;
            if (!missing.Exists(m => m.Category == category))
            {
                missing.Add((category, offered, theirs, optIn, blocked));
            }

            // What follows is judged as if it had been added.
            return optIn ?? "";
        }

        string kex = Choose(SshAlgorithmCategory.KeyExchange, static m => m.KeyExchangeAlgorithms, configured.KeyExchange, legacy.KeyExchange);
        string hostKey = Choose(SshAlgorithmCategory.HostKey, static m => m.ServerHostKeyAlgorithms, configured.HostKey, legacy.HostKey);
        string cipherIn = Choose(SshAlgorithmCategory.Cipher, static m => m.EncryptionClientToServer, configured.Ciphers, legacy.Ciphers,
            static name => name == ChaCha);
        string cipherOut = Choose(SshAlgorithmCategory.Cipher, static m => m.EncryptionServerToClient, configured.Ciphers, legacy.Ciphers,
            static name => name == ChaCha);

        // RFC 5647 §5.1 as OpenSSH applies it: an AEAD cipher brings its own integrity and the MAC lists are not used.
        string? macIn = CipherSpec.Find(cipherIn) is { IsAead: true } ? null
            : Choose(SshAlgorithmCategory.Mac, static m => m.MacClientToServer, configured.Macs, legacy.Macs, name => IsCbc(cipherIn) && IsEtm(name));
        string? macOut = CipherSpec.Find(cipherOut) is { IsAead: true } ? null
            : Choose(SshAlgorithmCategory.Mac, static m => m.MacServerToClient, configured.Macs, legacy.Macs, name => IsCbc(cipherOut) && IsEtm(name));
        string compressionIn = Choose(SshAlgorithmCategory.Compression, static m => m.CompressionClientToServer, configured.Compression, legacy.Compression);
        string compressionOut = Choose(SshAlgorithmCategory.Compression, static m => m.CompressionServerToClient, configured.Compression, legacy.Compression);

        if (missing.Count > 0)
        {
            // A kind that nothing would fix is reported first: adding the others would not connect.
            int first = Math.Max(0, missing.FindIndex(static m => m.OptIn is null));
            (SshAlgorithmCategory category, IReadOnlyList<string> offered, IReadOnlyList<string> theirs, string? optIn, bool blocked) = missing[first];
            missing.RemoveAt(first);
            throw new SshNegotiationException(category, offered, theirs, optIn, blocked, advice: null, server: role == SshRole.Server,
                configured, [.. missing.Select(static m => (m.Category, m.Theirs, m.OptIn))]);
        }

        if (protect && (Vulnerable(cipherIn, macIn) || Vulnerable(cipherOut, macOut)))
        {
            throw new SshNegotiationException(SshAlgorithmCategory.Cipher, ours.EncryptionClientToServer, peer.EncryptionClientToServer,
                optIn: null, blockedByTerrapinProtection: true, advice: sentWithoutPeer
                    ? "The peer lacks strict key exchange and its KEXINIT did not arrive in time, so ours was sent still offering modes "
                        + "open to the Terrapin attack, and the two offers select one. Remove chacha20-poly1305@openssh.com and the CBC "
                        + "ciphers from Ciphers, which also ends the wait, or set AllowTerrapinVulnerableModes to accept the risk."
                    : null, server: role == SshRole.Server, configured, others: []);
        }

        return new SshNegotiatedAlgorithms(kex, hostKey, cipherIn, cipherOut, macIn, macOut, compressionIn, compressionOut, strict);
    }

    private static SshAlgorithms.NameKind Kind(SshAlgorithmCategory category) => category switch
    {
        SshAlgorithmCategory.KeyExchange => SshAlgorithms.NameKind.KeyExchange,
        SshAlgorithmCategory.Cipher => SshAlgorithms.NameKind.Cipher,
        SshAlgorithmCategory.Mac => SshAlgorithms.NameKind.Mac,
        SshAlgorithmCategory.Compression => SshAlgorithms.NameKind.Compression,
        _ => SshAlgorithms.NameKind.Signature,
    };

    private static bool Vulnerable(string cipher, string? mac) => cipher == ChaCha || (IsCbc(cipher) && mac is not null && IsEtm(mac));

    private static bool IsCbc(string cipher) => cipher.EndsWith("-cbc", StringComparison.Ordinal);

    private static bool IsEtm(string mac) => mac.EndsWith("-etm@openssh.com", StringComparison.Ordinal);

    private static bool IsMarker(string name) =>
        name is ExtInfoClient or ExtInfoServer or StrictClient or StrictServer or StrictClientOpenSsh or StrictServerOpenSsh;

    private static string? First(IEnumerable<string> preferred, IReadOnlyList<string> other)
    {
        foreach (string name in preferred)
        {
            if (other.Contains(name))
            {
                return name;
            }
        }

        return null;
    }
}
