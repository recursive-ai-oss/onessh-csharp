using System.Collections.Immutable;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A client connection, explicitly. Nothing is read from disk or the environment: the one-line <see cref="Ssh"/> calls
/// do that.</summary>
public sealed record SshClientSettings
{
    /// <summary>Settings for <paramref name="destination"/>, with everything else at its default. No file and no environment
    /// variable is read, and no host alias is looked up.</summary>
    /// <param name="destination"><c>user@host</c>, <c>user@host:port</c> or <c>ssh://user@host:port</c>. An IPv6 address with a
    /// port goes in brackets. In the <c>ssh://</c> form the user is percent-encoded.</param>
    /// <param name="hostKeyVerifier">Decides whether to trust the server.</param>
    /// <param name="credentials">Tried in order.</param>
    /// <exception cref="ArgumentException">The destination names no user, or is not one.</exception>
    public static SshClientSettings For(string destination, ISshHostKeyVerifier hostKeyVerifier, params ImmutableArray<SshCredential> credentials)
    {
        ArgumentNullException.ThrowIfNull(hostKeyVerifier);
        SshDestination parsed = SshDestination.ParseWithPort(destination);
        return new SshClientSettings
        {
            Host = parsed.Host,
            Port = parsed.Port ?? 22,
            UserName = parsed.User ?? throw new ArgumentException("The destination names no user: write user@host.", nameof(destination)),
            HostKeyVerifier = hostKeyVerifier,
            Credentials = credentials.IsDefault ? [] : credentials,
        };
    }

    /// <summary>The server's name or address; also what host key verification is about. An address in any spelling .NET
    /// accepts (<c>127.1</c>, <c>0:0:0:0:0:0:0:1</c>) is kept in its usual one, and a scope (<c>%zone</c>) only on a link-local
    /// IPv6 address.</summary>
    /// <exception cref="ArgumentException">It reads as an address but is not a usable one, such as <c>::1%example.com</c>.</exception>
    public required string Host
    {
        get;
        init => field = HostAddress.Canonical(value);
    }

    /// <summary>Default 22.</summary>
    public int Port { get; init; } = 22;

    /// <summary>The user.</summary>
    public required string UserName { get; init; }

    /// <summary>Tried in order.</summary>
    public ImmutableArray<SshCredential> Credentials { get; init; } = [];

    /// <summary>Decides whether to trust the server. There is no default.</summary>
    public required ISshHostKeyVerifier HostKeyVerifier { get; init; }

    /// <summary>The smallest RSA key, in bits, that is accepted (ssh_config(5) <c>RequiredRSASize</c>). A server whose host key is
    /// smaller is refused with <see cref="SshHostKeyTooSmallException"/>; a smaller key in <see cref="Credentials"/> is not
    /// offered. Default 1024, which is also the least that can be set.</summary>
    /// <exception cref="ArgumentOutOfRangeException">A value under 1024.</exception>
    public int MinimumRsaKeyBits
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, SmallestRsaKeyBits);
            field = value;
        }
    } = SmallestRsaKeyBits;

    internal const int SmallestRsaKeyBits = 1024;

    /// <summary>The algorithms offered.</summary>
    public SshAlgorithmPreferences Algorithms { get; init; } = SshAlgorithms.Default(SshRole.Client);

    /// <summary>The pace of what is typed in a session with a pseudo-terminal, against a watcher who times the packets to learn
    /// what was typed (<c>ssh</c>'s <c>ObscureKeystrokeTiming</c>). While someone types, small writes leave only at this interval,
    /// which delays each by up to that much, and for one to three seconds after the last one a packet of the same size goes out at
    /// every interval that has nothing to carry. Writes over 220 bytes leave at once. Default 20 ms; zero turns it off; at most
    /// one second. It applies only when the server takes <c>ping@openssh.com</c>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Negative, or over one second.</exception>
    public TimeSpan KeystrokeInterval
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, TimeSpan.FromSeconds(1));
            field = value;
        }
    } = RecursiveAI.OneSsh.Protocol.SshClientEngineOptions.DefaultKeystrokeInterval;

    /// <summary>The permission bits left off a Unix socket this side listens on for a local forward, as <c>ssh</c>'s
    /// <c>StreamLocalBindMask</c>: the socket's mode is 0777 without them. The default, 0177, lets only this user connect. Some
    /// systems do not check the mode of a socket, so keep it in a directory of your own.</summary>
    public UnixFileMode StreamLocalBindMask { get; init; } =
        UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <summary>Whether a local forward on a Unix socket first removes what is at its path, as <c>ssh</c>'s
    /// <c>StreamLocalBindUnlink</c>: any file or link there is deleted, a directory is not. Off by default, and then the path must
    /// not exist.</summary>
    public bool StreamLocalBindUnlink { get; init; }

    /// <summary>Limits of the connection.</summary>
    public SshLimits Limits { get; init; } = SshLimits.Default;

    /// <summary>The time allowed to open the transport. Default 30 seconds.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    // ConnectTimeout as a timer takes it.
    internal TimeSpan ConnectWait => Protocol.TimeLimit.ForTimer(ConnectTimeout);

    /// <summary>Opens the transport instead of TCP: a proxy command, a WebSocket, a test pipe. The connection owns the stream.</summary>
    public Func<CancellationToken, ValueTask<Stream>>? OpenTransport { get; init; }

    /// <summary>The clock behind every deadline of the connection. Default <see cref="System.TimeProvider.System"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>The most bytes <see cref="SshConnection.RunAsync"/> collects, standard output and standard error together, so a
    /// server cannot fill memory. Default 256 MiB.</summary>
    public long MaxCollectedOutputBytes { get; init; } = 256 * 1024 * 1024;

    /// <summary>Variables requested for every session opened on the connection, as <c>SendEnv</c> and <c>SetEnv</c> do. A
    /// command's own <see cref="SshCommand.Environment"/> wins. A server may refuse any of them; see
    /// <see cref="SshSession.RefusedEnvironment"/>. Copied when set; names are case-sensitive. Default none.</summary>
    public IReadOnlyDictionary<string, string> Environment
    {
        get;
        init => field = value.ToImmutableDictionary(StringComparer.Ordinal);
    } = ImmutableDictionary<string, string>.Empty;

    /// <summary>Closes channels that carry nothing, as <c>ssh</c>'s <c>ChannelTimeout</c>. Each entry names a channel type, with
    /// wildcards, and the idle time; the first that matches a channel applies, and <c>global</c> is the idle time of all channels
    /// together (see <see cref="SshChannelTimeout"/>). A channel closed this way fails with
    /// <see cref="SshChannelTimeoutException"/>. Default none.</summary>
    public ImmutableArray<SshChannelTimeout> ChannelTimeouts { get; init; } = [];

    // The session keywords of a configured destination, for ShellAsync.
    internal Configuration.SshSessionDefaults? SessionDefaults { get; init; }

    // What the configuration says beyond the above, for the one-line calls: why credentials were left out, and how long the
    // server may take to present its host key.
    internal CredentialNotes? Notes { get; init; }

    // Grows while logging in, as a key or token turns out to be unusable.
    internal string? CredentialNotes => Notes?.ToString();

    internal TimeSpan? HandshakeTimeout { get; init; }

    /// <summary>The ssh-agent lent to every command and shell of the connection (<c>ForwardAgent</c>), as
    /// <see cref="SshCommand.ForwardAgentSocket"/>; never to subsystems or SCP copies. Null (default): no forwarding. Anyone who controls the
    /// server can use the agent's keys to sign while such a session is open. Jump hosts use their own settings.</summary>
    public string? ForwardAgentSocket { get; init; }

    /// <summary>The X display lent to every command and shell of the connection (<c>ssh -Y</c>); never to subsystems or copies.
    /// Null (default): no forwarding. A program on the server that reaches the display can read every keystroke and the screen;
    /// see <see cref="SshX11Forwarding"/>. Jump hosts use their own settings.</summary>
    public SshX11Forwarding? X11 { get; init; }

    /// <summary>Told the server's login banner (RFC 4252 §5.4), which arrives during authentication, also when that then fails.
    /// The text is the server's and untrusted: strip control characters before showing it on a terminal. It should not block.
    /// Each jump host's settings have their own. Default null: banners are dropped.</summary>
    public Action<string>? OnBanner { get; init; }

    /// <summary>Hosts to go through, first one first (ProxyJump), each with its own user, credentials, host key verifier,
    /// algorithms and limits. <see cref="SshConnection.ConnectAsync(SshClientSettings, System.Threading.CancellationToken)"/>
    /// logs in to each in turn over a <c>direct-tcpip</c> channel of the one before, within that host's
    /// <see cref="ConnectTimeout"/>; the returned connection owns them all. The first host may itself have jump hosts, which go
    /// before it; those of later hosts are not used, as each is reached through the one before. Only the first host may have
    /// <see cref="OpenTransport"/>. A failure at a hop raises <see cref="SshJumpHostException"/>.</summary>
    public ImmutableArray<SshClientSettings> JumpHosts { get; init; } = [];
}

/// <summary>Why credentials were left out, to add to an authentication failure.</summary>
internal sealed class CredentialNotes
{
    private readonly List<string> _notes = [];

    public void Add(string note)
    {
        lock (_notes)
        {
            if (!_notes.Contains(note))
            {
                _notes.Add(note);
            }
        }
    }

    public override string? ToString()
    {
        lock (_notes)
        {
            return _notes.Count > 0 ? string.Join(' ', _notes) : null;
        }
    }
}
