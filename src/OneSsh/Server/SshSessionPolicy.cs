using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneSsh.Protocol.Connection;

namespace RecursiveAI.OneSsh.Server;

/// <summary>A destination or listen address a forwarding grant covers.</summary>
/// <param name="HostPattern">A host name or address, where <c>*</c> and <c>?</c> are wildcards.</param>
/// <param name="Port">The port, or null for any.</param>
public sealed record SshForwardRule(string HostPattern, int? Port)
{
    /// <summary>
    /// For destinations (<see cref="SshSessionPolicy.LocalForwarding"/>): trust whatever the name resolves to. Default false, and then
    /// the server connects to a loopback, link-local, private or other non-public address, or one of its own, only when a rule also
    /// grants that address as written, or the name is <c>localhost</c> and the address loopback. A rule for <c>*</c> grants every
    /// address already. Set this for a name whose owner you trust to point anywhere, such as a host inside your own network.
    /// </summary>
    public bool AllowNonPublicAddresses { get; init; }
}

/// <summary>What one authenticated principal may do. Immutable, and deny by default: <see cref="None"/> grants nothing, and each
/// grant is named.</summary>
public sealed record SshSessionPolicy
{
    /// <summary>Grants nothing.</summary>
    public static SshSessionPolicy None { get; } = new();

    /// <summary>May start the shell.</summary>
    public bool AllowShell { get; init; }

    /// <summary>May run commands.</summary>
    public bool AllowExec { get; init; }

    /// <summary>May have a pseudo-terminal.</summary>
    public bool AllowPty { get; init; }

    /// <summary>When set, this runs instead of whatever shell, command or subsystem was asked for; the request is in
    /// <c>SSH_ORIGINAL_COMMAND</c>, as sshd(8) does for <c>command=</c>. It grants nothing: what the client asks for must be granted
    /// by itself (<see cref="AllowShell"/>, <see cref="AllowExec"/> or <see cref="Subsystems"/>), and the command is run only for a
    /// principal that has <see cref="AllowExec"/> or <see cref="AllowShell"/>: a grant of a subsystem or of scp alone never runs one. A forced
    /// <c>scp</c> command under a <see cref="Scp"/> grant is served by the built-in server and needs that grant only.</summary>
    public string? ForcedCommand { get; init; }

    /// <summary>The subsystems that may be started, by exact name.</summary>
    public ImmutableArray<string> Subsystems { get; init; } = [];

    /// <summary>Environment variable names the client may set; <c>*</c> and <c>?</c> are wildcards.</summary>
    public ImmutableArray<string> AcceptEnvironment { get; init; } = [];

    /// <summary>Variables set in every session.</summary>
    public ImmutableDictionary<string, string> Environment { get; init; } = ImmutableDictionary<string, string>.Empty;

    /// <summary>TCP destinations the client may reach through the server (<c>-L</c>, <c>-D</c>, jump hosts).</summary>
    public ImmutableArray<SshForwardRule> LocalForwarding { get; init; } = [];

    /// <summary>TCP addresses the server may listen on for the client (<c>-R</c>).</summary>
    public ImmutableArray<SshForwardRule> RemoteForwarding { get; init; } = [];

    /// <summary>Unix socket path patterns the client may connect to.</summary>
    public ImmutableArray<string> LocalStreamForwarding { get; init; } = [];

    /// <summary>Unix socket path patterns the server may listen on for the client.</summary>
    public ImmutableArray<string> RemoteStreamForwarding { get; init; } = [];

    /// <summary>TCP listeners for the client may be on addresses other than loopback, as <c>GatewayPorts clientspecified</c>. Default
    /// false: whatever address is asked for, the server listens on loopback only.</summary>
    public bool AllowGatewayPorts { get; init; }

    /// <summary>Copying files with <c>scp</c>, served by the server itself. When set, every <c>scp -t</c> and <c>scp -f</c> command is
    /// served this way, without <see cref="AllowExec"/> and never by the exec handler; a direction it does not grant is refused.
    /// Default null: such a command is an ordinary command.</summary>
    public SshScpGrant? Scp { get; init; }

    /// <summary>May forward an agent to the server (<c>ssh -A</c>): the session gets a socket named by <c>SSH_AUTH_SOCK</c> that
    /// relays to the client's agent until the program ends. Whatever runs as the server's user can reach that socket meanwhile,
    /// other principals' processes included.</summary>
    public bool AllowAgentForwarding { get; init; }

    /// <summary>May forward X11.</summary>
    public bool AllowX11Forwarding { get; init; }

    /// <summary>The most session channels open at once on one connection. Default 10, as <c>MaxSessions</c>.</summary>
    public int MaxSessions { get; init; } = 10;

    /// <summary>This policy narrowed by <paramref name="other"/>, as <c>authorized_keys</c> options and certificate restrictions narrow
    /// a principal's policy. The result never allows what either side refuses:
    /// <list type="bullet">
    /// <item>A flag is on only when both have it; <see cref="MaxSessions"/> is the smaller.</item>
    /// <item>Forward and pattern lists keep, for each pair of entries, the narrower one. Narrower means within, by that list's own matching rules. A pair of wildcard patterns of which neither
    /// covers the other is dropped, even where they overlap.</item>
    /// <item><see cref="Subsystems"/> are those in both; a <c>*</c> entry in <paramref name="other"/> keeps this policy's.</item>
    /// <item>A forced command of one side applies. When the two force different commands, nothing may run.</item>
    /// <item><see cref="Environment"/> keeps this policy's variables and adds those of <paramref name="other"/> that this policy's
    /// <see cref="AcceptEnvironment"/> names, so a key never sets a variable the client could not set itself.</item>
    /// </list></summary>
    public SshSessionPolicy Restrict(SshSessionPolicy other)
    {
        ArgumentNullException.ThrowIfNull(other);
        bool conflict = ForcedCommand is not null && other.ForcedCommand is not null && !string.Equals(ForcedCommand, other.ForcedCommand, StringComparison.Ordinal);
        ImmutableDictionary<string, string> environment = Environment;
        foreach ((string name, string value) in other.Environment)
        {
            if (!environment.ContainsKey(name) && AcceptEnvironment.Any(pattern => SshPatterns.Matches(pattern, name)))
            {
                environment = environment.Add(name, value);
            }
        }

        return new SshSessionPolicy
        {
            AllowShell = !conflict && AllowShell && other.AllowShell,
            AllowExec = !conflict && AllowExec && other.AllowExec,
            AllowPty = AllowPty && other.AllowPty,
            ForcedCommand = conflict ? null : ForcedCommand ?? other.ForcedCommand,
            Subsystems = conflict ? [] : other.Subsystems.Contains("*") ? Subsystems : [.. Subsystems.Where(other.Subsystems.Contains)],
            AcceptEnvironment = [.. SshPatterns.Intersect(AcceptEnvironment, other.AcceptEnvironment)],
            Environment = environment,
            LocalForwarding = Intersect(LocalForwarding, other.LocalForwarding),
            RemoteForwarding = Intersect(RemoteForwarding, other.RemoteForwarding),
            LocalStreamForwarding = [.. PolicyRules.IntersectPaths(LocalStreamForwarding, other.LocalStreamForwarding)],
            RemoteStreamForwarding = [.. PolicyRules.IntersectPaths(RemoteStreamForwarding, other.RemoteStreamForwarding)],
            AllowGatewayPorts = AllowGatewayPorts && other.AllowGatewayPorts,
            Scp = SshScpGrant.Narrow(Scp, conflict ? null : other.Scp),
            AllowAgentForwarding = AllowAgentForwarding && other.AllowAgentForwarding,
            AllowX11Forwarding = AllowX11Forwarding && other.AllowX11Forwarding,
            MaxSessions = Math.Min(MaxSessions, other.MaxSessions),
        };
    }

    /// <summary>Restricts nothing: the starting point that <c>authorized_keys</c> options narrow. It is a restriction, never a
    /// principal's policy.</summary>
    internal static SshSessionPolicy Unrestricted { get; } = new()
    {
        AllowShell = true,
        AllowExec = true,
        AllowPty = true,
        Subsystems = ["*"],
        AcceptEnvironment = ["*"],
        AllowGatewayPorts = true,
        Scp = SshScpGrant.Unrestricted,
        LocalForwarding = [new SshForwardRule("*", null)],
        RemoteForwarding = [new SshForwardRule("*", null)],
        LocalStreamForwarding = ["*"],
        RemoteStreamForwarding = ["*"],
        AllowAgentForwarding = true,
        AllowX11Forwarding = true,
        MaxSessions = int.MaxValue,
    };

    private static ImmutableArray<SshForwardRule> Intersect(ImmutableArray<SshForwardRule> first, ImmutableArray<SshForwardRule> second)
    {
        var result = new List<SshForwardRule>();
        foreach (SshForwardRule a in first)
        {
            foreach (SshForwardRule b in second)
            {
                if ((a.Port is null || b.Port is null || a.Port == b.Port) && PolicyRules.NarrowerHost(a.HostPattern, b.HostPattern) is { } host)
                {
                    var rule = new SshForwardRule(host, a.Port ?? b.Port) { AllowNonPublicAddresses = (a.AllowNonPublicAddresses || b.AllowNonPublicAddresses) && Trusts(a) && Trusts(b) };
                    if (!result.Contains(rule))
                    {
                        result.Add(rule);
                    }
                }
            }
        }

        return [.. result];

        static bool Trusts(SshForwardRule rule) => rule.AllowNonPublicAddresses || rule.HostPattern == "*";
    }
}
