using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Client
{
    /// <summary>A forwarding the configuration asks for that could not be set up. The connection goes on without it, as <c>ssh</c>
    /// does after its warning.</summary>
    /// <param name="Keyword"><c>localforward</c>, <c>remoteforward</c> or <c>dynamicforward</c>.</param>
    /// <param name="Listen">The address and port, or socket path, it was to listen on.</param>
    /// <param name="Origin">The file and line, or option, that asks for it.</param>
    /// <param name="Error">Why it failed.</param>
    public sealed record SshForwardingFailure(string Keyword, string Listen, string Origin, Exception Error);

    public sealed partial class SshConnection
    {
        /// <summary>The <c>LocalForward</c>, <c>RemoteForward</c> and <c>DynamicForward</c> lines of the configuration that could
        /// not be set up on this connection. Empty for a connection made from explicit settings. Under
        /// <c>ExitOnForwardFailure yes</c> the first failure is thrown instead.</summary>
        public ImmutableArray<SshForwardingFailure> FailedForwardings { get; internal set; } = [];
    }
}

namespace RecursiveAI.OneSsh.Client.Configuration
{
    /// <summary>The <c>LocalForward</c>, <c>RemoteForward</c> and <c>DynamicForward</c> lines of a configuration, set up on a
    /// connection as ssh(1) does. They end with the connection.</summary>
    internal static class ConfigForwards
    {
        /// <summary>Throws for a forwarding this library cannot make as the file asks.</summary>
        /// <exception cref="SshConfigurationException">There is one.</exception>
        public static void Check(SshHostConfiguration host, bool reportsPorts = false)
        {
            foreach (SshConfigForward forward in host.RemoteForwards)
            {
                if (forward.IsDynamic && forward.ListenPath is not null)
                {
                    throw Refused("remoteforward", forward, "a SOCKS proxy listens on a port");
                }

                if (forward is { ListenPort: 0 } && !reportsPorts)
                {
                    throw Refused("remoteforward", forward, "the port the server would choose could not be reported; name one, or call ForwardRemoteAsync");
                }
            }
        }

        /// <summary>Sets them up. One that cannot be made is passed over, as ssh goes on after its warning, unless
        /// <c>ExitOnForwardFailure</c> is set.</summary>
        // With "report", a forwarding that cannot be made is described to it, and so is the port a server chose.
        public static async Task StartAsync(
            SshConnection connection, SshHostConfiguration host, CancellationToken cancellationToken, Action<string>? report = null)
        {
            bool exit = host.GetValue("exitonforwardfailure") == "yes";
            IEnumerable<(string Keyword, SshConfigForward Forward)> all =
            [
                .. host.LocalForwards.Select(f => ("localforward", f)),
                .. host.DynamicForwards.Select(f => ("dynamicforward", f)),
                .. host.RemoteForwards.Select(f => ("remoteforward", f)),
            ];
            foreach ((string keyword, SshConfigForward forward) in all)
            {
                SshForward? made = null;
                Exception? failure = keyword == "remoteforward"
                    ? await TryAsync(connection, async () => made = await RemoteAsync(connection, host, forward, cancellationToken).ConfigureAwait(false))
                        .ConfigureAwait(false)
                    : await LocalAsync(connection, host, forward, cancellationToken).ConfigureAwait(false);
                if (failure is not null)
                {
                    connection.FailedForwardings = connection.FailedForwardings.Add(
                        new SshForwardingFailure(keyword, Describe(forward), forward.Origin.ToString(), failure));
                    report?.Invoke($"The {keyword} at {Describe(forward)} could not be set up: {failure.Message}");
                }
                else if (made is not null && forward.ListenPort == 0)
                {
                    report?.Invoke($"Allocated port {made.BoundPort} for remote forward to {forward.TargetPath ?? $"{forward.TargetHost}:{forward.TargetPort}"}");
                }

                if (failure is not null && exit)
                {
                    throw new SshConfigurationException($"the forwarding cannot be set up: {failure.Message}",
                        forward.Origin.File, forward.Origin.Line, keyword, failure);
                }
            }
        }

        private static string Describe(SshConfigForward forward) => forward.ListenPath
            ?? $"{forward.ListenAddress}{(forward.ListenAddress is null ? "port " : ":")}{forward.ListenPort}";

        // Null when it listens on at least one of its addresses, which is enough for ssh.
        private static async Task<Exception?> LocalAsync(
            SshConnection connection, SshHostConfiguration host, SshConfigForward forward, CancellationToken cancellationToken)
        {
            List<EndPoint> addresses = [];
            try
            {
                if (forward.ListenPath is { } path)
                {
                    addresses.Add(new UnixDomainSocketEndPoint(path));
                }
                else
                {
                    foreach (IPAddress address in await AddressesAsync(host, forward.ListenAddress, cancellationToken).ConfigureAwait(false))
                    {
                        addresses.Add(new IPEndPoint(address, forward.ListenPort!.Value));
                    }
                }
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
                return ex;
            }

            Exception? failure = null;
            bool listening = false;
            foreach (EndPoint listen in addresses)
            {
                Exception? error = await TryAsync(connection, () =>
                    forward.IsDynamic ? connection.ForwardDynamicAsync(listen, cancellationToken)
                    : forward.TargetPath is { } socket ? connection.ForwardLocalAsync(listen, socket, cancellationToken)
                    : connection.ForwardLocalAsync(listen, forward.TargetHost!, forward.TargetPort!.Value, cancellationToken)).ConfigureAwait(false);
                listening |= error is null;
                failure ??= error;
            }

            return listening ? null : failure ?? new SocketException((int)SocketError.AddressNotAvailable);
        }

        // ssh(1) -L: no address means loopback, or every address with GatewayPorts; empty or * means every address.
        private static async Task<IEnumerable<IPAddress>> AddressesAsync(
            SshHostConfiguration host, string? name, CancellationToken cancellationToken)
        {
            bool all = name is "" or "*" || (name is null && host.GetValue("gatewayports") == "yes");
            IPAddress[] addresses = all ? [IPAddress.Any, IPAddress.IPv6Any]
                : name is null or "localhost" ? [IPAddress.Loopback, IPAddress.IPv6Loopback]
                : await Dns.GetHostAddressesAsync(name, cancellationToken).ConfigureAwait(false);
            return host.GetValue("addressfamily") switch
            {
                "inet" => addresses.Where(a => a.AddressFamily == AddressFamily.InterNetwork),
                "inet6" => addresses.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6),
                _ => addresses,
            };
        }

        private static Task<SshForward> RemoteAsync(
            SshConnection connection, SshHostConfiguration host, SshConfigForward forward, CancellationToken cancellationToken)
        {
            // RFC 4254 §7.1: "localhost" is the server's loopback, an empty address every one.
            string bind = forward.ListenAddress switch { null => "localhost", "*" => string.Empty, var address => address };
            if (forward.IsDynamic)
            {
                // ssh_config(5) PermitRemoteOpen: any, none, or the destinations.
                ImmutableArray<string> permit = host.GetValues("permitremoteopen");
                return connection.ForwardRemoteDynamicAsync(
                    bind, forward.ListenPort!.Value, permit is ["any"] ? null : permit is ["none"] ? [] : permit, cancellationToken);
            }

            EndPoint destination = forward.TargetPath is { } socket
                ? new UnixDomainSocketEndPoint(socket)
                : new DnsEndPoint(forward.TargetHost!, forward.TargetPort!.Value);

            return forward.ListenPath is { } path
                ? connection.ForwardRemoteAsync(path, destination, cancellationToken)
                : connection.ForwardRemoteAsync(bind, forward.ListenPort!.Value, destination, cancellationToken);
        }

        // A lost connection is not a forwarding that failed: it is thrown.
        private static async Task<Exception?> TryAsync(SshConnection connection, Func<Task<SshForward>> start)
        {
            try
            {
                await start().ConfigureAwait(false);
                return null;
            }
            catch (Exception ex) when (ex is SshException or SocketException or IOException or ArgumentException or UnauthorizedAccessException
                && !connection.IsClosed)
            {
                return ex;
            }
        }

        private static SshConfigurationException Refused(string keyword, SshConfigForward forward, string why) =>
            new($"\"{keyword}\" cannot be honoured: {why}", forward.Origin.File, forward.Origin.Line, keyword);
    }
}
