using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Turns a resolved configuration into what a connection does. Whatever the files ask for that cannot be done is an error
/// naming the line; it is never passed over.</summary>
internal static class ConfigConnection
{
    // Timers cannot run much longer than this, and no connection setting means more than it.
    private static readonly TimeSpan LongestInterval = TimeSpan.FromDays(30);

    /// <summary>Throws for the first thing the configuration asks for that this library does not do. A jump host, and a
    /// connection made to copy files, only carry: what concerns a session or forwarding is not asked of them, as with <c>ssh -W</c>
    /// and <c>scp</c>.</summary>
    /// <exception cref="SshConfigurationException">Such a thing is asked for.</exception>
    public static void Check(SshHostConfiguration host, bool carriesOnly, bool reportsPorts = false, bool appliesSession = false)
    {
        RefuseUnless(host, "tunnel", "tunnel devices are not supported", "no", "false");
        RefuseUnless(host, "pubkeyauthentication", "host binding cannot be turned off", "yes", "no", "host-bound");
        if (carriesOnly)
        {
            return;
        }

        ConfigForwards.Check(host, reportsPorts);
        if (!appliesSession && host.GetValue("permitlocalcommand") == "yes")
        {
            // Nothing between resolving and the caller's own connect would run it.
            RefuseUnless(host, "localcommand", "the caller does not run local commands", "none");
        }
    }

    /// <summary>What the session keywords ask of a shell or a command (ssh_config(5) RemoteCommand, RequestTTY, SessionType,
    /// StdinNull and ForkAfterAuthentication). A library cannot go to the background; what is left of that keyword is that
    /// no input is read.</summary>
    public static SshSessionDefaults SessionDefaults(SshHostConfiguration host, string? terminal) => new(
        host.GetValue("remotecommand") is { } command && !command.Equals("none", StringComparison.OrdinalIgnoreCase) ? command : null,
        host.GetValue("requesttty")!,
        host.GetValue("stdinnull") == "yes" || host.GetValue("forkafterauthentication") == "yes",
        host.GetValue("sessiontype")!,
        terminal ?? "");

    public static ImmutableArray<SshChannelTimeout> ChannelTimeouts(SshHostConfiguration host) =>
        [.. host.GetValues("channeltimeout").Where(static v => v != "none").Select(ConfigValues.ChannelTimeout)];

    /// <summary>Only trusted forwarding is offered. <c>ForwardX11</c> without <c>ForwardX11Trusted</c> asks for the restricted
    /// kind, which is not set up: the connection goes on without a display rather than lend it more than was asked.
    /// <c>ForwardX11Timeout</c> concerns the restricted kind only.</summary>
    public static bool ForwardsX11(SshHostConfiguration host) =>
        host.GetValue("forwardx11") == "yes" && host.GetValue("forwardx11trusted") == "yes";

    /// <summary>False when the configuration keeps public key authentication out; the line that does.</summary>
    public static SshConfigSetting? PublicKeyDisabledBy(SshHostConfiguration host)
    {
        SshConfigSetting? pubkey = Find(host, "pubkeyauthentication");
        if (pubkey?.Values[0] == "no")
        {
            return pubkey;
        }

        SshConfigSetting? preferred = Find(host, "preferredauthentications");
        return preferred is not null && !preferred.Values[0].Split(',').Contains("publickey") ? preferred : null;
    }

    /// <summary>The Kerberos credential the configuration asks for, or null: <c>GSSAPIAuthentication yes</c>, unless
    /// <c>PreferredAuthentications</c> leaves the method out. It is off by default, as in ssh.</summary>
    public static (SshGssapiCredential Credential, bool AfterPublicKeys)? Gssapi(SshHostConfiguration host)
    {
        if (host.GetValue("gssapiauthentication") != "yes")
        {
            return null;
        }

        int gssapi = 0;
        int publicKey = 1;
        if (Find(host, "preferredauthentications") is { } preferred)
        {
            string[] methods = preferred.Values[0].Split(',');
            gssapi = Array.IndexOf(methods, "gssapi-with-mic");
            publicKey = Array.IndexOf(methods, "publickey");
            if (gssapi < 0)
            {
                return null;
            }
        }

        var credential = new SshGssapiCredential { DelegateCredentials = host.GetValue("gssapidelegatecredentials") == "yes" };
        return (credential, publicKey >= 0 && publicKey < gssapi);
    }

    public static TimeSpan KeystrokeInterval(SshHostConfiguration host) => host.GetValue("obscurekeystroketiming") switch
    {
        "no" => TimeSpan.Zero,
        "yes" or null => Protocol.SshClientEngineOptions.DefaultKeystrokeInterval,
        var interval => TimeSpan.FromMilliseconds(int.Parse(interval, CultureInfo.InvariantCulture)),
    };

    public static SshLimits Limits(SshHostConfiguration host)
    {
        SshLimits limits = SshLimits.Default;
        if (host.ServerAliveInterval > TimeSpan.Zero)
        {
            limits = limits with
            {
                KeepAliveInterval = Shorter(host.ServerAliveInterval, LongestInterval),
                KeepAliveCountMax = host.ServerAliveCountMax,
            };
        }

        if (Find(host, "rekeylimit") is { Values: [var bytes, var seconds] })
        {
            long size = long.Parse(bytes, CultureInfo.InvariantCulture);
            var time = TimeSpan.FromSeconds(long.Parse(seconds, CultureInfo.InvariantCulture));

            // "default" and "none" keep this library's own bounds.
            limits = limits with
            {
                RekeyAfterBytes = size > 0 ? size : limits.RekeyAfterBytes,
                RekeyInterval = time > TimeSpan.Zero ? Shorter(time, LongestInterval) : limits.RekeyInterval,
            };
        }

        return limits;
    }

    /// <summary>What <c>SendEnv</c> and <c>SetEnv</c> ask each session to carry; <c>SetEnv</c> wins.</summary>
    public static ImmutableDictionary<string, string> Environment(
        SshHostConfiguration host, IEnumerable<string> localNames, Func<string, string?> localValue)
    {
        var result = ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);
        ImmutableArray<string> patterns = host.GetValues("sendenv");
        if (!patterns.IsEmpty)
        {
            foreach (string name in localNames)
            {
                if (patterns.Any(p => ConfigPatterns.Match(name, p)) && localValue(name) is { } value)
                {
                    result[name] = value;
                }
            }
        }

        foreach (string pair in host.GetValues("setenv"))
        {
            int equals = pair.IndexOf('=', StringComparison.Ordinal);
            result[pair[..equals]] = pair[(equals + 1)..];
        }

        return result.ToImmutable();
    }

    /// <summary>Strict unless the file says <c>accept-new</c> or <c>no</c>; a changed or revoked key is refused either way.</summary>
    public static SshHostKeyVerifiers.KnownHostsVerifier HostKeys(SshHostConfiguration host, KnownHostsCommand? command = null)
    {
        ImmutableArray<string> user = [.. host.UserKnownHostsFiles.Select(f => f.Value)];
        ImmutableArray<string> system = [.. host.GlobalKnownHostsFiles.Select(f => f.Value)];
        bool update = Rotates(host);
        if (host.StrictHostKeyChecking is SshConfigHostKeyChecking.AcceptNew or SshConfigHostKeyChecking.No)
        {
            return (SshHostKeyVerifiers.KnownHostsVerifier)SshHostKeyVerifiers.AcceptNewFrom(
                user, system, host.GetValue("hashknownhosts") == "yes", update, command);
        }

        // Only a user's file is ever rewritten.
        return update && !user.IsEmpty
            ? new SshHostKeyVerifiers.KnownHostsVerifier([.. user, .. system], update: true) { Command = command }
            : (SshHostKeyVerifiers.KnownHostsVerifier)SshHostKeyVerifiers.KnownHostsFrom([.. user, .. system], command);
    }

    // "ask" needs a question, and a program has nobody to put it to: like ssh in batch mode, it records nothing. A
    // KnownHostsCommand does not change this (observed): rotation still asks that the user's file holds the server's key, so a
    // key only the command vouches for leads to no write.
    private static bool Rotates(SshHostConfiguration host) => host.GetValue("updatehostkeys") == "yes";

    /// <summary>The verifier that records a key the user has said yes to.</summary>
    public static ISshHostKeyVerifier RecordingHostKeys(SshHostConfiguration host, KnownHostsCommand? command = null) =>
        SshHostKeyVerifiers.AcceptNewFrom(
            [.. host.UserKnownHostsFiles.Select(f => f.Value)], [.. host.GlobalKnownHostsFiles.Select(f => f.Value)],
            host.GetValue("hashknownhosts") == "yes", Rotates(host), command);

    /// <summary><c>CheckHostIP</c> around a verifier, or the verifier itself.</summary>
    public static ISshHostKeyVerifier CheckingAddress(SshHostConfiguration host, SshHostKeyVerifiers.KnownHostsVerifier known, ISshHostKeyVerifier inner)
    {
        if (host.GetValue("checkhostip") != "yes")
        {
            return inner;
        }

        return new CheckHostIpVerifier(
            inner,
            (context, token) => known.ReadAsync(context, "HOSTNAME", token),
            (context, token) => known.ReadAsync(context, "ADDRESS", token),
            host.UserKnownHostsFiles is [var first, ..] ? first.Value : null,
            host.GetValue("hashknownhosts") == "yes",
            strict: host.StrictHostKeyChecking != SshConfigHostKeyChecking.No);
    }

    public static Func<CancellationToken, ValueTask<Stream>> Transport(SshHostConfiguration host, TimeSpan perAttempt)
    {
        string name = host.HostName.Value;
        int port = host.Port.Value;
        AddressFamily family = host.GetValue("addressfamily") switch
        {
            "inet" => AddressFamily.InterNetwork,
            "inet6" => AddressFamily.InterNetworkV6,
            _ => AddressFamily.Unspecified,
        };
        string? bind = host.GetValue("bindaddress");
        // ssh(1): BindAddress wins over BindInterface (observed against OpenSSH 10.6).
        SshConfigSetting? device = bind is null ? Find(host, "bindinterface") : null;
        if (device?.Values[0] == "none")
        {
            device = null;
        }

        bool checkAddress = host.GetValue("checkhostip") == "yes";
        bool keepAlive = host.GetValue("tcpkeepalive") != "no";
        int attempts = Attempts(host);
        return async cancellationToken =>
        {
            for (int attempt = 1; ; attempt++)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(perAttempt);
                try
                {
                    return await OpenTcpAsync(name, port, family, bind, device, keepAlive, checkAddress, deadline.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is SocketException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
                {
                    if (attempt >= attempts)
                    {
                        if (ex is SocketException)
                        {
                            throw;
                        }

                        throw new TimeoutException($"Connecting to {name}:{port} took longer than ConnectTimeout ({perAttempt}).", ex);
                    }

                    await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                }
            }
        };
    }

    public static int Attempts(SshHostConfiguration host) =>
        Math.Clamp(int.Parse(host.GetValue("connectionattempts")!, CultureInfo.InvariantCulture), 1, 1000);

    private static async ValueTask<Stream> OpenTcpAsync(
        string host, int port, AddressFamily family, string? bind, SshConfigSetting? device, bool keepAlive, bool checkAddress,
        CancellationToken cancellationToken)
    {
        IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, family, cancellationToken).ConfigureAwait(false);
        IPAddress[] local = bind is null ? [] : await Dns.GetHostAddressesAsync(bind, family, cancellationToken).ConfigureAwait(false);
        if (device is not null)
        {
            local = InterfaceAddresses(device);
        }

        SocketException? failure = null;
        foreach (IPAddress address in addresses)
        {
            IPAddress? source = local.FirstOrDefault(a => a.AddressFamily == address.AddressFamily);
            if ((bind is not null || device is not null) && source is null)
            {
                continue;
            }

            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, keepAlive);
                if (source is not null)
                {
                    socket.Bind(new IPEndPoint(source, 0));
                }

                await socket.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);
                return checkAddress
                    // The address asked for, as ssh checks it: the socket may report another (0.0.0.0 is reported as loopback).
                    ? new SshTcpStream(socket, new IPEndPoint(address, port))
                    : new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException ex)
            {
                socket.Dispose();
                failure = ex;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw failure ?? new SocketException((int)SocketError.AddressFamilyNotSupported);
    }

    // The addresses of an interface to send from, with those only good on the link last.
    private static IPAddress[] InterfaceAddresses(SshConfigSetting setting)
    {
        SshConfigurationException Error(string problem, Exception? inner = null) =>
            new(problem, setting.Origin.File, setting.Origin.Line, "bindinterface", inner);
        try
        {
            NetworkInterface device = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(i => i.Name == setting.Values[0])
                ?? throw Error($"there is no network interface \"{setting.Values[0]}\"");
            IPAddress[] addresses = [.. device.GetIPProperties().UnicastAddresses.Select(a => a.Address).OrderBy(a => a.IsIPv6LinkLocal)];
            return addresses.Length > 0 ? addresses : throw Error($"the network interface \"{setting.Values[0]}\" has no address");
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
            throw Error("the network interfaces cannot be listed here", ex);
        }
    }

    private static TimeSpan Shorter(TimeSpan a, TimeSpan b) => a < b ? a : b;

    private static SshConfigSetting? Find(SshHostConfiguration host, string keyword) => host.Settings.FirstOrDefault(s => s.Keyword == keyword);

    private static void RefuseUnless(SshHostConfiguration host, string keyword, string why, params ReadOnlySpan<string> harmless)
    {
        if (host.GetValue(keyword) is { } value && Find(host, keyword) is { } setting && !harmless.Contains(value))
        {
            throw Unsupported(keyword, setting.Origin, why);
        }
    }

    private static void Refuse(SshHostConfiguration host, string keyword, string why) =>
        throw Unsupported(keyword, Find(host, keyword)?.Origin, why);

    private static SshConfigurationException Unsupported(string keyword, SshConfigOrigin? origin, string why) =>
        new($"\"{keyword}\" cannot be honoured: {why}", origin?.File, origin?.Line ?? 0, keyword);
}

/// <summary>The verifier of one configured connection: looks the key up under <c>HostKeyAlias</c>, leaves the algorithm order alone
/// when the file sets <c>HostKeyAlgorithms</c>, and says when the handshake got this far.</summary>
internal sealed class ConfiguredHostKeyVerifier(ISshHostKeyVerifier inner, string? alias, bool keepOrder) : ISshHostKeyVerifier
{
    /// <summary>Called when a host key arrives. Set only while connecting.</summary>
    public Action? Reached { get; set; }

    /// <summary>Run before the algorithms are offered, with the host and port: <c>KnownHostsCommand</c> is asked which keys
    /// there are to prefer.</summary>
    public Func<string, int, CancellationToken, ValueTask>? Prepare { get; set; }

    public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
    {
        Reached?.Invoke();
        return inner.VerifyAsync(Named(context), cancellationToken);
    }

    // An alias stands for the host whatever its port, so it is looked up as a bare name.
    public IReadOnlyList<string> PreferredAlgorithms(string host, int port) =>
        keepOrder ? [] : alias is null ? inner.PreferredAlgorithms(host, port) : inner.PreferredAlgorithms(alias, KnownHostName.DefaultPort);

    public ValueTask<bool> WantsHostKeyProofAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken) =>
        inner.WantsHostKeyProofAsync(Named(context), announced, cancellationToken);

    public ValueTask UpdateHostKeysAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken) =>
        inner.UpdateHostKeysAsync(Named(context), hostKeys, cancellationToken);

    private SshHostKeyContext Named(SshHostKeyContext context) =>
        alias is null ? context : context with { Host = alias, Port = KnownHostName.DefaultPort };
}

/// <summary>What the session keywords of a destination's configuration ask.</summary>
internal sealed record SshSessionDefaults(string? RemoteCommand, string RequestTty, bool StdinNull, string SessionType, string Terminal)
{
    public bool NoSession => SessionType == "none";

    public bool Subsystem => SessionType == "subsystem";

    /// <summary>The errors ssh gives for a call that cannot be made of this destination.</summary>
    /// <param name="command">The command the caller gave; null for a shell.</param>
    /// <exception cref="SshConfigurationException">The call asks for what the configuration rules out.</exception>
    public void Require(string? command)
    {
        SshConfigurationException Error(string keyword, string problem) => new(problem, null, 0, keyword);
        if (NoSession)
        {
            throw Error("sessiontype", "SessionType none asks for no session");
        }

        if (command is not null && RemoteCommand is not null)
        {
            throw Error("remotecommand", "a command cannot be given to a destination with a RemoteCommand");
        }

        if (command is null && Subsystem)
        {
            throw Error("sessiontype", "SessionType subsystem needs the name of the subsystem as the command");
        }
    }
}

/// <summary>A TCP stream that says which address it reached, for <c>CheckHostIP</c>.</summary>
internal sealed class SshTcpStream(Socket socket, IPEndPoint peer) : NetworkStream(socket, ownsSocket: true)
{
    public IPEndPoint Peer => peer;
}
