using System;
using System.Collections.Immutable;

namespace RecursiveAI.OneSsh.Algorithms;

/// <summary>The algorithms one side offers, preferred first. Names this build cannot run are left out of the offer;
/// see <see cref="SshAlgorithms.IsAvailable"/>.
/// Setting a list to a name this library knows as another kind of algorithm throws <see cref="ArgumentException"/>.</summary>
public sealed record SshAlgorithmPreferences
{
    private readonly ImmutableArray<string> _keyExchange;
    private readonly ImmutableArray<string> _hostKey;
    private readonly ImmutableArray<string> _publicKey;
    private readonly ImmutableArray<string> _certificateAuthority;
    private readonly ImmutableArray<string> _ciphers;
    private readonly ImmutableArray<string> _macs;
    private readonly ImmutableArray<string> _compression;

    /// <summary>Key exchange methods. Protocol markers (<c>ext-info-c</c>, strict-KEX) are added by the transport.</summary>
    public required ImmutableArray<string> KeyExchange
    {
        get => _keyExchange;
        init => _keyExchange = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.KeyExchange, nameof(KeyExchange));
    }

    /// <summary>Server host key algorithms.</summary>
    public required ImmutableArray<string> HostKey
    {
        get => _hostKey;
        init => _hostKey = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.Signature, nameof(HostKey));
    }

    /// <summary>Signature algorithms for user public keys: what a client may use and a server accepts.</summary>
    public required ImmutableArray<string> PublicKey
    {
        get => _publicKey;
        init => _publicKey = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.Signature, nameof(PublicKey));
    }

    /// <summary>Signature algorithms accepted on certificates from a certificate authority.</summary>
    public required ImmutableArray<string> CertificateAuthority
    {
        get => _certificateAuthority;
        init => _certificateAuthority = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.Signature, nameof(CertificateAuthority));
    }

    /// <summary>Encryption ciphers, both directions.</summary>
    public required ImmutableArray<string> Ciphers
    {
        get => _ciphers;
        init => _ciphers = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.Cipher, nameof(Ciphers));
    }

    /// <summary>MACs, both directions. Not used with AEAD ciphers.</summary>
    public required ImmutableArray<string> Macs
    {
        get => _macs;
        init => _macs = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.Mac, nameof(Macs));
    }

    /// <summary>Compression methods.</summary>
    public required ImmutableArray<string> Compression
    {
        get => _compression;
        init => _compression = SshAlgorithms.Checked(value, SshAlgorithms.NameKind.Compression, nameof(Compression));
    }

    /// <summary>When the peer does not support strict key exchange, the ChaCha20-Poly1305 and CBC with encrypt-then-MAC modes are
    /// dropped, because the Terrapin attack applies to them. Set true to keep them anyway. Default false.</summary>
    public bool AllowTerrapinVulnerableModes { get; init; }

    /// <summary>These preferences with <paramref name="names"/> added after what each list holds, as <c>+name</c> does in
    /// <c>ssh_config</c>; a name already there is not repeated. Each name says which list it belongs to; a signature algorithm such
    /// as <c>ssh-rsa</c> goes into both <see cref="HostKey"/> and <see cref="PublicKey"/>, never into
    /// <see cref="CertificateAuthority"/>. This is how a legacy algorithm is switched on: what is added may be weak.</summary>
    /// <exception cref="ArgumentException">A name this library does not know, or never implements.</exception>
    public SshAlgorithmPreferences Add(params ReadOnlySpan<string> names)
    {
        SshAlgorithmPreferences result = this;
        foreach (string name in names)
        {
            ArgumentNullException.ThrowIfNull(name, nameof(names));
            result = SshAlgorithms.KindOf(name) switch
            {
                SshAlgorithms.NameKind.KeyExchange => result with { KeyExchange = With(result.KeyExchange, name) },
                SshAlgorithms.NameKind.Signature => result with { HostKey = With(result.HostKey, name), PublicKey = With(result.PublicKey, name) },
                SshAlgorithms.NameKind.Cipher => result with { Ciphers = With(result.Ciphers, name) },
                SshAlgorithms.NameKind.Mac => result with { Macs = With(result.Macs, name) },
                SshAlgorithms.NameKind.Compression => result with { Compression = With(result.Compression, name) },
                _ => throw new ArgumentException($"{name} is not an algorithm this library knows.", nameof(names)),
            };
        }

        return result;
    }

    private static ImmutableArray<string> With(ImmutableArray<string> list, string name) => list.Contains(name) ? list : list.Add(name);
}
