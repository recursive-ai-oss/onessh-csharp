using System.Collections.Immutable;
using System.Linq;
using System.Security.Cryptography;

namespace RecursiveAI.OneSsh.Algorithms;

/// <summary>The algorithm names this library knows, the preference sets, and which names this build can run.
/// The default sets follow OpenSSH <see cref="TrackedOpenSshRelease"/> (as reported by <c>ssh -G</c> and <c>sshd -T</c>), without the
/// algorithms listed as legacy and without post-quantum signatures.</summary>
public static class SshAlgorithms
{
    /// <summary>The OpenSSH release the default sets follow.</summary>
    public const string TrackedOpenSshRelease = "10.6";

    private const string Cert = "-cert-v01@openssh.com";

    private static readonly ImmutableArray<string> ServerKex =
    [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
    ];

    private static readonly ImmutableArray<string> ClientKex = ServerKex.AddRange(
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256");

    private static readonly ImmutableArray<string> Signatures =
    [
        "ssh-ed25519" + Cert,
        "ecdsa-sha2-nistp256" + Cert,
        "ecdsa-sha2-nistp384" + Cert,
        "ecdsa-sha2-nistp521" + Cert,
        "sk-ssh-ed25519" + Cert,
        "sk-ecdsa-sha2-nistp256" + Cert,
        "webauthn-sk-ecdsa-sha2-nistp256" + Cert,
        "rsa-sha2-512" + Cert,
        "rsa-sha2-256" + Cert,
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ];

    private static readonly ImmutableArray<string> CaSignatures =
    [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ];

    private static readonly ImmutableArray<string> DefaultCiphers =
    [
        "chacha20-poly1305@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
    ];

    private static readonly ImmutableArray<string> DefaultMacs =
    [
        "umac-64-etm@openssh.com",
        "umac-128-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "umac-64@openssh.com",
        "umac-128@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-512",
    ];

    private static readonly ImmutableArray<string> LegacyKex =
    [
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group1-sha1",
    ];

    private static readonly ImmutableArray<string> LegacySignatures = ["ssh-rsa" + Cert, "ssh-rsa", "ssh-dss"];

    private static readonly ImmutableArray<string> LegacyCiphers = ["aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc"];

    private static readonly ImmutableArray<string> LegacyMacs =
    [
        "hmac-sha1-etm@openssh.com",
        "hmac-sha1",
        "hmac-sha1-96-etm@openssh.com",
        "hmac-sha1-96",
        "hmac-md5-etm@openssh.com",
        "hmac-md5",
        "hmac-md5-96-etm@openssh.com",
        "hmac-md5-96",
    ];

    private static readonly ImmutableArray<string> FipsSignatures =
    [
        "ecdsa-sha2-nistp256" + Cert,
        "ecdsa-sha2-nistp384" + Cert,
        "ecdsa-sha2-nistp521" + Cert,
        "rsa-sha2-512" + Cert,
        "rsa-sha2-256" + Cert,
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ];

    private static readonly ImmutableArray<string> FipsKex =
        ["mlkem768nistp256-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"];

    /// <summary>The default set.</summary>
    public static SshAlgorithmPreferences Default(SshRole role) => new()
    {
        KeyExchange = role == SshRole.Client ? ClientKex : ServerKex,
        HostKey = Signatures,
        PublicKey = Signatures,
        CertificateAuthority = CaSignatures,
        Ciphers = DefaultCiphers,
        Macs = DefaultMacs,
        // ssh_config(5) defaults Compression to no; sshd offers zlib@openssh.com.
        Compression = role == SshRole.Client ? ["none"] : ["none", "zlib@openssh.com"],
    };

    /// <summary>The default set followed by the legacy algorithms, for old devices. Everything added is weak: SHA-1 and MD5,
    /// CBC modes, 1024-bit groups, DSA. A server offers them only when its operator asks for this set or names them.</summary>
    public static SshAlgorithmPreferences Legacy(SshRole role)
    {
        SshAlgorithmPreferences set = Default(role);
        return set with
        {
            KeyExchange = set.KeyExchange.AddRange(LegacyKex),
            HostKey = set.HostKey.AddRange(LegacySignatures),
            PublicKey = set.PublicKey.AddRange(LegacySignatures),
            CertificateAuthority = set.CertificateAuthority.Add("ssh-rsa"),
            Ciphers = set.Ciphers.AddRange(LegacyCiphers),
            Macs = set.Macs.AddRange(LegacyMacs),
        };
    }

    /// <summary>Only FIPS-approved algorithms that run on the platform's cryptographic module: NIST curves, RSA with SHA-2,
    /// ML-KEM with a NIST curve, AES and HMAC-SHA-2. Finite-field DH is not in the set because the platform offers none. This selects
    /// algorithms; it does not make the process FIPS validated.</summary>
    public static SshAlgorithmPreferences Fips(SshRole role) => new()
    {
        KeyExchange = FipsKex,
        HostKey = FipsSignatures,
        PublicKey = FipsSignatures,
        CertificateAuthority = ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"],
        Ciphers = ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"],
        Macs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"],
        Compression = ["none"],
    };

    internal enum NameKind
    {
        KeyExchange,
        Signature,
        Cipher,
        Mac,
        Compression,
    }

    /// <summary>The list, unless it holds a name of another kind: that would be offered and then fail while a peer's bytes are
    /// being processed. Unknown names pass; they are dropped from the offer.</summary>
    internal static ImmutableArray<string> Checked(ImmutableArray<string> names, NameKind kind, string list)
    {
        foreach (string name in names.IsDefault ? [] : names)
        {
            NameKind? known = KindOf(name);
            if (known is not null && known != kind)
            {
                throw new ArgumentException($"{list} holds {name}, which is a {known} algorithm.", list);
            }
        }

        return names;
    }

    /// <summary>What kind of algorithm a name is, or null for a name this library does not know.</summary>
    internal static NameKind? KindOf(string name) => name switch
    {
        _ when ClientKex.Contains(name) || LegacyKex.Contains(name) || FipsKex.Contains(name) => NameKind.KeyExchange,
        _ when Signatures.Contains(name) || LegacySignatures.Contains(name) => NameKind.Signature,
        _ when DefaultCiphers.Contains(name) || LegacyCiphers.Contains(name) => NameKind.Cipher,
        _ when DefaultMacs.Contains(name) || LegacyMacs.Contains(name) => NameKind.Mac,
        "none" or "zlib" or "zlib@openssh.com" => NameKind.Compression,
        _ => null,
    };

    /// <summary>The code that adds <paramref name="names"/> to the settings in use, for an error to quote. Settings other than the
    /// default must be added to, or following the advice would drop what was changed before.</summary>
    internal static string AddInstruction(SshAlgorithmPreferences? configured, SshRole role, IReadOnlyList<string> names)
    {
        bool unchanged = configured is null || SameNames(Available(configured), Available(Default(role)));
        string start = unchanged ? $"SshAlgorithms.Default(SshRole.{role})" : "settings.Algorithms";
        return $"Algorithms = {start}.Add({string.Join(", ", names.Select(static n => $"\"{n}\""))})";
    }

    // Order aside: what is offered first does not change what adding a name does.
    private static bool SameNames(SshAlgorithmPreferences a, SshAlgorithmPreferences b)
    {
        static bool Same(ImmutableArray<string> x, ImmutableArray<string> y) => x.Length == y.Length && x.All(y.Contains);
        return Same(a.KeyExchange, b.KeyExchange) && Same(a.HostKey, b.HostKey) && Same(a.PublicKey, b.PublicKey)
            && Same(a.Ciphers, b.Ciphers) && Same(a.Macs, b.Macs) && Same(a.Compression, b.Compression)
            && a.AllowTerrapinVulnerableModes == b.AllowTerrapinVulnerableModes;
    }

    /// <summary>True for the weak algorithms that are off until they are named.</summary>
    internal static bool IsLegacy(string name) =>
        LegacyKex.Contains(name) || LegacySignatures.Contains(name) || LegacyCiphers.Contains(name) || LegacyMacs.Contains(name);

    /// <summary>True when a host key of this type could answer one of the host key algorithms, plain or certificate. A key that
    /// could not is one the settings forbid, and no operation is made with it: under <see cref="Fips"/> that keeps an Ed25519
    /// key, which runs on managed code, from being used to sign or verify.</summary>
    internal static bool PermitsHostKeyType(ImmutableArray<string> hostKeyAlgorithms, string keyType)
    {
        string[] names = keyType switch
        {
            "ssh-rsa" => ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
            "sk-ecdsa-sha2-nistp256@openssh.com" => [keyType, "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"],
            _ => [keyType],
        };
        return names.Any(name => hostKeyAlgorithms.Contains(name)
            || hostKeyAlgorithms.Contains(name.Replace("@openssh.com", string.Empty, StringComparison.Ordinal) + Cert));
    }

    /// <summary>True when this build can run the algorithm on this platform. Some need a primitive that the referenced OneCrypto
    /// package does not have yet; in a browser only the managed primitives, hashes and HMAC-SHA exist. Unknown names are false.</summary>
    public static bool IsAvailable(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        bool platform = !OperatingSystem.IsBrowser();
        return name switch
        {
            "mlkem768x25519-sha256" or "curve25519-sha256" or "curve25519-sha256@libssh.org" => true,
            "ssh-ed25519" or "ssh-ed25519" + Cert or "sk-ssh-ed25519@openssh.com" or "sk-ssh-ed25519" + Cert => true,
            "hmac-sha2-256" or "hmac-sha2-512" or "hmac-sha2-256-etm@openssh.com" or "hmac-sha2-512-etm@openssh.com" => true,
            "hmac-sha1" or "hmac-sha1-etm@openssh.com" or "hmac-sha1-96" or "hmac-sha1-96-etm@openssh.com" => true,
            "none" or "zlib@openssh.com" or "zlib" => true,
            "mlkem768nistp256-sha256" => platform && MLKem.IsSupported,
            "ecdh-sha2-nistp256" or "ecdh-sha2-nistp384" or "ecdh-sha2-nistp521" => platform,
            // Verified everywhere: OneCrypto has managed verification where the platform has none. Signing needs the platform.
            "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384" or "ecdsa-sha2-nistp521" => true,
            "ecdsa-sha2-nistp256" + Cert or "ecdsa-sha2-nistp384" + Cert or "ecdsa-sha2-nistp521" + Cert => true,
            "sk-ecdsa-sha2-nistp256@openssh.com" or "sk-ecdsa-sha2-nistp256" + Cert => true,
            "rsa-sha2-256" or "rsa-sha2-512" or "rsa-sha2-256" + Cert or "rsa-sha2-512" + Cert or "ssh-rsa" or "ssh-rsa" + Cert => true,
            "hmac-md5" or "hmac-md5-etm@openssh.com" or "hmac-md5-96" or "hmac-md5-96-etm@openssh.com" => platform,
            "aes128-gcm@openssh.com" or "aes256-gcm@openssh.com" => platform && AesGcm.IsSupported,
            "aes128-cbc" or "aes192-cbc" or "aes256-cbc" or "3des-cbc" => platform,
#if ONECRYPTO_CHACHA20_POLY1305
            "chacha20-poly1305@openssh.com" => true,
#endif
#if ONECRYPTO_AES_CTR
            "aes128-ctr" or "aes192-ctr" or "aes256-ctr" => platform,
#endif
#if ONECRYPTO_UMAC
            "umac-64@openssh.com" or "umac-128@openssh.com" or "umac-64-etm@openssh.com" or "umac-128-etm@openssh.com" => platform,
#endif
#if ONECRYPTO_FFDH
            "diffie-hellman-group-exchange-sha256" or "diffie-hellman-group14-sha256" or "diffie-hellman-group16-sha512" or "diffie-hellman-group18-sha512" => true,
            "diffie-hellman-group-exchange-sha1" or "diffie-hellman-group14-sha1" or "diffie-hellman-group1-sha1" => true,
#endif
#if ONECRYPTO_SNTRUP761
            "sntrup761x25519-sha512" or "sntrup761x25519-sha512@openssh.com" => true,
#endif
#if ONECRYPTO_SSH_DSA
            "ssh-dss" => true,
#endif
#if ONECRYPTO_WEBAUTHN
            "webauthn-sk-ecdsa-sha2-nistp256@openssh.com" or "webauthn-sk-ecdsa-sha2-nistp256" + Cert => platform,
#endif
            _ => false,
        };
    }

    /// <summary>The preferences without the names <see cref="IsAvailable"/> rejects: what is actually offered.</summary>
    public static SshAlgorithmPreferences Available(SshAlgorithmPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        return preferences with
        {
            KeyExchange = Filter(preferences.KeyExchange),
            HostKey = Filter(preferences.HostKey),
            PublicKey = Filter(preferences.PublicKey),
            CertificateAuthority = Filter(preferences.CertificateAuthority),
            Ciphers = Filter(preferences.Ciphers),
            Macs = Filter(preferences.Macs),
            Compression = Filter(preferences.Compression),
        };
    }

    private static ImmutableArray<string> Filter(ImmutableArray<string> names) => names.RemoveAll(static n => !IsAvailable(n));
}
