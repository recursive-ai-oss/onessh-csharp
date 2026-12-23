using System.Collections.Immutable;
using System.Net;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Server;

/// <summary>A host key the server signs with.</summary>
public sealed class SshHostKey : IDisposable
{
    /// <summary>Uses <paramref name="key"/>, which the caller keeps and disposes.</summary>
    public SshHostKey(ISigningKey key, SshCertificate? certificate = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        Key = key;
        PublicKey = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
        Certificate = certificate;
    }

    // True when the key was made here, from a file.
    private bool OwnsKey { get; init; }

    /// <summary>The host key in the private key file at <paramref name="path"/> (the OpenSSH format or PEM; see
    /// <see cref="SshKeyFile"/>). Dispose the result, after the server has stopped, to dispose the key.</summary>
    /// <param name="path">The key file, used as written.</param>
    /// <param name="passphrase">The passphrase of an encrypted file.</param>
    /// <param name="certificate">A host certificate for the key, or null.</param>
    /// <exception cref="UnauthorizedAccessException">The file cannot be read, or group or others have access to it (not checked
    /// on Windows).</exception>
    /// <exception cref="IOException">The file is missing or cannot be read.</exception>
    /// <exception cref="SshParseException">The file is not a private key.</exception>
    /// <exception cref="RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException">The passphrase is missing or wrong.</exception>
    /// <exception cref="NotSupportedException">The key's type or the file's form is not supported.</exception>
    public static SshHostKey FromFile(string path, ReadOnlySpan<char> passphrase = default, SshCertificate? certificate = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ThrowIfOpenToOthers(path);
        ISigningKey key = SshKeyFile.Load(path, passphrase);
        try
        {
            return new SshHostKey(key, certificate) { OwnsKey = true };
        }
        catch
        {
            (key as IDisposable)?.Dispose();
            throw;
        }
    }

    /// <summary>The server's own host key, kept at <paramref name="path"/>: read if the file is there, else a new Ed25519 key is
    /// written there unencrypted, readable by its owner only, with its directories. An existing file is never replaced, and of two
    /// servers that start together one key wins. Dispose the result, after the server has stopped, to dispose the key.</summary>
    /// <exception cref="UnauthorizedAccessException">Group or others have access to the file (not checked on Windows), or it
    /// cannot be read or written.</exception>
    /// <exception cref="IOException">The file is not an unencrypted private key, or cannot be written.</exception>
    public static SshHostKey LoadOrCreate(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!File.Exists(path))
        {
            HostKeyFile.Create(path);
        }

        try
        {
            return FromFile(path);
        }
        catch (Exception ex) when (ex is SshParseException or RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException or NotSupportedException)
        {
            throw new IOException($"{path} is not an unencrypted private key this library can use.", ex);
        }
    }

    /// <summary>Disposes a key read from a file. A key given to the constructor stays the caller's, and this does nothing.</summary>
    public void Dispose()
    {
        if (OwnsKey)
        {
            (Key as IDisposable)?.Dispose();
        }
    }

    private static void ThrowIfOpenToOthers(string path)
    {
        const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsBrowser() && (File.GetUnixFileMode(path) & Others) != 0)
        {
            throw new UnauthorizedAccessException($"The host key {path} is open to others; chmod 600 it.");
        }
    }

    /// <summary>The signing key.</summary>
    public ISigningKey Key { get; }

    /// <summary>Its public key.</summary>
    public SshPublicKey PublicKey { get; }

    /// <summary>A host certificate for it, or null.</summary>
    public SshCertificate? Certificate { get; }
}

/// <summary>The limits across a server's connections. All are on by default.</summary>
public sealed record SshServerLimits
{
    /// <summary>The most connections at once. Default 1024.</summary>
    public int MaxConnections { get; init; } = 1024;

    /// <summary>Unauthenticated connections from which new ones start to be dropped at random. Default 10 (<c>MaxStartups 10:30:100</c>).</summary>
    public int MaxStartupsBegin { get; init; } = 10;

    /// <summary>The drop probability in percent at <see cref="MaxStartupsBegin"/>, rising to 100 at <see cref="MaxStartupsFull"/>. Default 30.</summary>
    public int MaxStartupsRate { get; init; } = 30;

    /// <summary>The most unauthenticated connections. Default 100.</summary>
    public int MaxStartupsFull { get; init; } = 100;

    /// <summary>The most unauthenticated connections from one source: an IPv4 address or an IPv6 /64 network. More are closed at
    /// once. Null (default) is one fewer than <see cref="MaxStartupsBegin"/> (at least 1), so that one source alone never makes
    /// others be dropped. Zero turns it off, which lets one address lock everybody else out for the grace time; do that only
    /// where clients share an address, behind a proxy or a NAT, and limit them there. Connections without an IP address are
    /// not counted.</summary>
    public int? MaxStartupsPerSource { get; init; }

    /// <summary>The most sessions one principal may have across connections. Default 64.</summary>
    public int MaxSessionsPerPrincipal { get; init; } = 64;

    /// <summary>The most addresses, ports and socket paths one connection may have the server listen on. Default 16.</summary>
    public int MaxListenersPerConnection { get; init; } = 16;

    /// <summary>The most listeners one principal may have across connections. Default 64.</summary>
    public int MaxListenersPerPrincipal { get; init; } = 64;

    /// <summary>How long a forwarded connection may take to be established: the server connecting to the destination, or the client
    /// opening its channel. Default 30 seconds.</summary>
    public TimeSpan ForwardConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>A connection as <see cref="SshServerSettings.AdmitConnection"/> learns of it.</summary>
/// <param name="ConnectionId">Names the connection: the same on its authentication attempts
/// (<see cref="SshAuthenticationAttempt.ConnectionId"/>), its sessions (<see cref="SshSessionContext.ConnectionId"/>) and its audit
/// events (<see cref="SshAuditEvent"/>). Random, 16 hexadecimal digits.</param>
/// <param name="RemoteEndPoint">The client's address, when known.</param>
public sealed record SshConnectionInfo(string ConnectionId, EndPoint? RemoteEndPoint);

/// <summary>A server: its host keys and the three stages, authenticate, authorize and serve.</summary>
public sealed record SshServerSettings
{
    /// <summary>The host keys, at least one.</summary>
    public required ImmutableArray<SshHostKey> HostKeys { get; init; }

    /// <summary>Host keys that will be used later: clients that update their known hosts (<c>UpdateHostKeys</c>) learn them now,
    /// and they are proved like the others, but no key exchange is signed with them. Default none.</summary>
    public ImmutableArray<SshHostKey> UpcomingHostKeys { get; init; } = [];

    /// <summary>Tells each client, once it has authenticated, the public keys of <see cref="HostKeys"/> and
    /// <see cref="UpcomingHostKeys"/> (draft-miller-sshm-hostkey-update). Default true. A client that updates its known hosts also
    /// drops keys of this host that are no longer announced.</summary>
    public bool AnnounceHostKeys { get; init; } = true;

    /// <summary>Authenticate.</summary>
    public required ISshAuthenticator Authenticator { get; init; }

    /// <summary>Authorize, when every principal gets the same policy. Default: nothing.</summary>
    public SshSessionPolicy Policy { get; init; } = SshSessionPolicy.None;

    /// <summary>The first display number given to a session with X11 forwarding (<see cref="SshSessionPolicy.AllowX11Forwarding"/>),
    /// as <c>X11DisplayOffset</c>: the server takes the first free TCP port from 6000 plus this, on loopback only. From 0 to 59535.
    /// Default 10.</summary>
    public int X11DisplayOffset { get; init; } = 10;

    /// <summary>Authorize per principal; when set it is used instead of <see cref="Policy"/>. An exception closes the connection.</summary>
    public Func<SshPrincipal, CancellationToken, ValueTask<SshSessionPolicy>>? Authorize { get; init; }

    /// <summary>Serves exec requests. Null refuses them whatever the policy says.</summary>
    public SshSessionHandler? Exec { get; init; }

    /// <summary>Serves shells. Null refuses them.</summary>
    public SshSessionHandler? Shell { get; init; }

    /// <summary>These settings with shells and commands run as real processes (<see cref="SshSessionHandlers.Process"/>). The policy
    /// still has to grant them. The copy counts connection limits on its own.</summary>
    public SshServerSettings WithProcesses(ISshProcessBackend? backend = null)
    {
        SshSessionHandler handler = SshSessionHandlers.Process(backend);
        return this with { Shell = handler, Exec = handler };
    }

    /// <summary>Serves named subsystems, for example <c>sftp</c>.</summary>
    public ImmutableDictionary<string, SshSessionHandler> Subsystems { get; init; } = ImmutableDictionary<string, SshSessionHandler>.Empty;

    /// <summary>These settings with <paramref name="name"/> added to <see cref="Subsystems"/>, replacing a handler of that name.
    /// The policy still has to grant it. The copy counts connection limits on its own.</summary>
    public SshServerSettings WithSubsystem(string name, SshSessionHandler handler)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(handler);
        return this with { Subsystems = Subsystems.SetItem(name, handler) };
    }

    /// <summary>The algorithms offered.</summary>
    public SshAlgorithmPreferences Algorithms { get; init; } = SshAlgorithms.Default(SshRole.Server);

    /// <summary>Limits of each connection.</summary>
    public SshLimits Limits { get; init; } = SshLimits.Default;

    /// <summary>Limits across connections.</summary>
    public SshServerLimits ServerLimits { get; init; } = new();

    /// <summary>
    /// Called when a connection arrives, before any byte is exchanged, with its id and the client's address when known. Return null to refuse
    /// the connection, or an object that is disposed once when that connection has closed, however it ended; use it to share limits
    /// (per address, say) with other protocols. Null (default) admits every connection within <see cref="ServerLimits"/>, which are
    /// checked first.
    /// <para>It holds up only its own connection, which counts as unauthenticated meanwhile. The time it takes is part of
    /// <see cref="SshLimits.AuthenticationTimeout"/>; its token is cancelled when that ends or the listener stops or drains. A
    /// refusal, an exception or running out of time closes the connection and is audited. An object returned too late is disposed at
    /// once. An exception from disposing is ignored; disposing runs on the connection's task and should be quick.</para>
    /// </summary>
    public Func<SshConnectionInfo, CancellationToken, ValueTask<IDisposable?>>? AdmitConnection { get; init; }

    /// <summary>Text shown before authentication, or null.</summary>
    public string? Banner { get; init; }

    /// <summary>Receives audit events, or null.</summary>
    public ISshAuditSink? Audit { get; init; }
}
