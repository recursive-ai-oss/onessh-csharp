using System.Collections.Immutable;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>What both roles configure on an <see cref="SshEngine"/>.</summary>
public abstract record SshEngineOptions
{
    private protected SshEngineOptions()
    {
    }

    /// <summary>The software version in the identification string <c>SSH-2.0-…</c> (RFC 4253 §4.2): printable ASCII, no spaces or
    /// minus signs.</summary>
    public string SoftwareVersion { get; init; } = "OneSsh";

    /// <summary>The algorithms to offer. Unavailable names are dropped.</summary>
    public required SshAlgorithmPreferences Algorithms { get; init; }

    /// <summary>The connection's limits.</summary>
    public SshLimits Limits { get; init; } = SshLimits.Default;

    // Tests turn this off to stand in for a peer that predates strict key exchange.
    internal bool OfferStrictKeyExchange { get; init; } = true;
}

/// <summary>Options of a client engine.</summary>
public sealed record SshClientEngineOptions : SshEngineOptions
{
    /// <summary>The user to authenticate as.</summary>
    public required string UserName { get; init; }

    /// <summary>The credentials, tried in this order as far as the server's allowed methods permit. Secrets and signatures are
    /// asked for through events.</summary>
    public ImmutableArray<SshCredential> Credentials { get; init; } = [];

    /// <summary>The pace of what is typed on a channel with a pseudo-terminal, against a watcher who times the packets to learn
    /// what was typed. While someone types, small writes leave only at this interval, and for one to three seconds after the
    /// last one a packet of the same size goes out at every interval that has nothing to carry. Default 20 ms, as <c>ssh</c>;
    /// zero turns it off. It applies only when the server takes <c>ping@openssh.com</c>.</summary>
    public TimeSpan KeystrokeInterval
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, TimeSpan.FromSeconds(1));
            field = value;
        }
    } = DefaultKeystrokeInterval;

    internal static TimeSpan DefaultKeystrokeInterval => TimeSpan.FromMilliseconds(20);

    /// <summary>Channels that carry nothing are closed (<see cref="ChannelTimedOut"/>). The first entry that matches a channel
    /// applies. A command's sending counts from the time of the latest <see cref="SshEngine.Advance"/> or
    /// <see cref="SshEngine.Receive"/>. Default none.</summary>
    public ImmutableArray<SshChannelTimeout> ChannelTimeouts { get; init; } = [];
}

/// <summary>A server host key as the engine needs it: public parts only. Signing is asked for through
/// <see cref="SignatureRequired"/>.</summary>
/// <param name="PublicKey">The key.</param>
/// <param name="Certificate">A host certificate for the key, or null.</param>
public sealed record SshHostPublicKey(SshPublicKey PublicKey, SshCertificate? Certificate = null);

/// <summary>Options of a server engine.</summary>
public sealed record SshServerEngineOptions : SshEngineOptions
{
    /// <summary>The host keys.</summary>
    public required ImmutableArray<SshHostPublicKey> HostKeys { get; init; }

    /// <summary>The authentication methods advertised, for example <c>publickey</c> and <c>password</c>.</summary>
    public required ImmutableArray<string> AuthenticationMethods { get; init; }

    /// <summary>Text sent before authentication (SSH_MSG_USERAUTH_BANNER), or null.</summary>
    public string? Banner { get; init; }
}
