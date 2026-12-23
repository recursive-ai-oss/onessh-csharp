using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using RecursiveAI.OneSsh.Algorithms;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Where a value came from.</summary>
public enum SshConfigOriginKind
{
    /// <summary>Nothing set it.</summary>
    Default,

    /// <summary>The caller's destination or request.</summary>
    Request,

    /// <summary>A line of a file.</summary>
    File,
}

/// <summary>Where a value came from.</summary>
/// <param name="Kind">The kind of source.</param>
/// <param name="File">The file, or null.</param>
/// <param name="Line">The line from 1, or 0.</param>
public sealed record SshConfigOrigin(SshConfigOriginKind Kind, string? File = null, int Line = 0)
{
    internal static SshConfigOrigin Default { get; } = new(SshConfigOriginKind.Default);

    internal static SshConfigOrigin Request { get; } = new(SshConfigOriginKind.Request);

    /// <inheritdoc/>
    public override string ToString() => Kind == SshConfigOriginKind.File ? $"{File} line {Line}" : Kind.ToString();
}

/// <summary>A value and where it came from.</summary>
/// <param name="Value">The value.</param>
/// <param name="Origin">Its source.</param>
public sealed record SshConfigValue<T>(T Value, SshConfigOrigin Origin);

/// <summary>One line of a file that took effect.</summary>
/// <param name="Keyword">The keyword in lower case, under its current name.</param>
/// <param name="Values">The arguments, with tokens, environment variables and <c>~</c> expanded where the keyword takes them,
/// flags as <c>yes</c> or <c>no</c> and times in seconds.</param>
/// <param name="Written">The same arguments before expansion.</param>
/// <param name="Origin">The line.</param>
public sealed record SshConfigSetting(string Keyword, ImmutableArray<string> Values, ImmutableArray<string> Written, SshConfigOrigin Origin);

/// <summary>A port or socket forwarding.</summary>
public sealed record SshConfigForward
{
    /// <summary>The address to listen on: null when the file names none (loopback), empty or <c>*</c> for all.</summary>
    public string? ListenAddress { get; init; }

    /// <summary>The port to listen on; 0 asks the server to choose. Null for a socket.</summary>
    public int? ListenPort { get; init; }

    /// <summary>The Unix socket to listen on, or null.</summary>
    public string? ListenPath { get; init; }

    /// <summary>The host to connect to, or null.</summary>
    public string? TargetHost { get; init; }

    /// <summary>The port to connect to, or null.</summary>
    public int? TargetPort { get; init; }

    /// <summary>The Unix socket to connect to, or null.</summary>
    public string? TargetPath { get; init; }

    /// <summary>True when there is no fixed target and each connection names it with SOCKS.</summary>
    public bool IsDynamic => TargetHost is null && TargetPath is null;

    /// <summary>The line it came from.</summary>
    public required SshConfigOrigin Origin { get; init; }
}

/// <summary>One host of a <c>ProxyJump</c>.</summary>
/// <param name="User">The user named, or null.</param>
/// <param name="Host">The host, without brackets.</param>
/// <param name="Port">The port named, or null.</param>
public sealed record SshConfigJump(string? User, string Host, int? Port);

/// <summary>An algorithm a file names that this build cannot offer.</summary>
/// <param name="Keyword">The keyword that names it.</param>
/// <param name="Name">The algorithm.</param>
/// <param name="Origin">The line.</param>
public sealed record SshConfigUnsupportedAlgorithm(string Keyword, string Name, SshConfigOrigin Origin);

/// <summary><c>StrictHostKeyChecking</c>.</summary>
public enum SshConfigHostKeyChecking
{
    /// <summary><c>ask</c>, the default.</summary>
    Ask,

    /// <summary><c>yes</c>: never add a key.</summary>
    Yes,

    /// <summary><c>accept-new</c>: add the key of a new host.</summary>
    AcceptNew,

    /// <summary><c>no</c> or <c>off</c>. ssh then goes on past a changed key with restrictions; this library has no way to do
    /// that, so treat it as <see cref="AcceptNew"/>.</summary>
    No,
}

/// <summary>What the files say for one destination. Nothing here has been acted on.</summary>
public sealed record SshHostConfiguration
{
    /// <summary>The host as the caller named it.</summary>
    public required string OriginalHost { get; init; }

    /// <summary>The name or address to connect to.</summary>
    public required SshConfigValue<string> HostName { get; init; }

    /// <summary>The port.</summary>
    public required SshConfigValue<int> Port { get; init; }

    /// <summary>The user.</summary>
    public required SshConfigValue<string> UserName { get; init; }

    /// <summary>The name to look the host key up under instead of <see cref="HostName"/>, or null.</summary>
    public SshConfigValue<string>? HostKeyAlias { get; init; }

    /// <summary>Private key files to try, expanded, in order: the configured ones, else ssh's defaults. A file need not
    /// exist.</summary>
    public required ImmutableArray<SshConfigValue<string>> IdentityFiles { get; init; }

    /// <summary>Certificate files, expanded.</summary>
    public required ImmutableArray<SshConfigValue<string>> CertificateFiles { get; init; }

    /// <summary>The user's known hosts files, expanded.</summary>
    public required ImmutableArray<SshConfigValue<string>> UserKnownHostsFiles { get; init; }

    /// <summary>The system's known hosts files, expanded.</summary>
    public required ImmutableArray<SshConfigValue<string>> GlobalKnownHostsFiles { get; init; }

    /// <summary>The algorithms to offer: the request's sets as the files change them.</summary>
    public required SshAlgorithmPreferences Algorithms { get; init; }

    /// <summary>Algorithms the files name that are not offered because this library or build does not have them.</summary>
    public required ImmutableArray<SshConfigUnsupportedAlgorithm> UnsupportedAlgorithms { get; init; }

    // HostbasedAcceptedAlgorithms, which only the host-based login reads.
    internal ImmutableArray<string> HostBasedAlgorithms { get; init; }

    /// <summary>Hosts to go through, first one first; empty for none.</summary>
    public required ImmutableArray<SshConfigJump> ProxyJump { get; init; }

    /// <summary>The command that carries the connection, with tokens expanded, for the user's shell, or null. It has not been
    /// run.</summary>
    public SshConfigValue<string>? ProxyCommand { get; init; }

    /// <summary><c>LocalForward</c> lines.</summary>
    public required ImmutableArray<SshConfigForward> LocalForwards { get; init; }

    /// <summary><c>RemoteForward</c> lines.</summary>
    public required ImmutableArray<SshConfigForward> RemoteForwards { get; init; }

    /// <summary><c>DynamicForward</c> lines.</summary>
    public required ImmutableArray<SshConfigForward> DynamicForwards { get; init; }

    /// <summary>Every line that took effect, in the order it was obtained, including keywords this library accepts and does
    /// nothing with.</summary>
    public required ImmutableArray<SshConfigSetting> Settings { get; init; }

    internal SshConfigKnownHostsCommand? KnownHostsCommand { get; init; }

    /// <summary><c>StrictHostKeyChecking</c>.</summary>
    public SshConfigHostKeyChecking StrictHostKeyChecking => GetValue("stricthostkeychecking") switch
    {
        "yes" => SshConfigHostKeyChecking.Yes,
        "accept-new" => SshConfigHostKeyChecking.AcceptNew,
        "no" => SshConfigHostKeyChecking.No,
        _ => SshConfigHostKeyChecking.Ask,
    };

    /// <summary><c>ConnectTimeout</c>, or null when none is set.</summary>
    public TimeSpan? ConnectTimeout => Seconds("connecttimeout");

    /// <summary><c>ServerAliveInterval</c>; zero sends no keepalives.</summary>
    public TimeSpan ServerAliveInterval => Seconds("serveraliveinterval") ?? TimeSpan.Zero;

    /// <summary><c>ServerAliveCountMax</c>. Default 3.</summary>
    public int ServerAliveCountMax => int.Parse(GetValue("serveralivecountmax")!, CultureInfo.InvariantCulture);

    /// <summary>The first configured argument of a keyword, else ssh's default for it, else null. The keyword is written in
    /// lower case.</summary>
    public string? GetValue(string keyword) => GetValues(keyword) is [var first, ..] ? first : null;

    /// <summary>The arguments of every line of a keyword that took effect, else ssh's default.</summary>
    public ImmutableArray<string> GetValues(string keyword)
    {
        ArgumentNullException.ThrowIfNull(keyword);
        ImmutableArray<string> values = [.. Settings.Where(s => s.Keyword == keyword).SelectMany(s => s.Values)];
        if (values.Length > 0)
        {
            return values;
        }

        // ssh stops learning keys by default once the known hosts file is moved or DNS is consulted, as ssh_config(5) says.
        bool quiet = keyword == "updatehostkeys"
            && Settings.Any(s => s.Keyword == "userknownhostsfile" || (s.Keyword == "verifyhostkeydns" && s.Values[0] is not ("no" or "false")));
        return quiet ? ["no"] : ConfigKeywords.DefaultValues(keyword);
    }

    private TimeSpan? Seconds(string keyword) =>
        GetValue(keyword) is { } text && text != "none" ? TimeSpan.FromSeconds(long.Parse(text, CultureInfo.InvariantCulture)) : null;
}
