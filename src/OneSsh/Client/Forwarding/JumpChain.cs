using System.Linq;
using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>Connects through jump hosts: each connection runs over a direct-tcpip channel of the one before.</summary>
internal static class JumpChain
{
    public static async Task<SshConnection> ConnectAsync(SshClientSettings settings, CancellationToken cancellationToken)
    {
        List<SshClientSettings> hops = Flatten(settings);
        var jumps = new List<SshConnection>(hops.Count);
        try
        {
            for (int i = 0; i < hops.Count; i++)
            {
                SshClientSettings hop = hops[i];
                int index = i;

                // A failure to open the transport names its hop itself.
                try
                {
                    jumps.Add(await SshConnection.ConnectOpeningAsync(
                        hop,
                        () => index == 0 ? FirstTransportAsync(hop, cancellationToken) : TunnelAsync(jumps, hops, hop, cancellationToken),
                        cancellationToken).ConfigureAwait(false));
                }
                catch (Exception ex) when (IsFailure(ex) && ex is not SshJumpHostException)
                {
                    // A hop before this one may be what broke.
                    ThrowIfLost(jumps, hops, ex);
                    throw new SshJumpHostException(i + 1, hop.Host, hop.Port, ex);
                }
            }

            SshConnection connection;
            try
            {
                connection = await SshConnection.ConnectOpeningAsync(
                    settings, () => TunnelAsync(jumps, hops, settings, cancellationToken), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (IsFailure(ex))
            {
                ThrowIfLost(jumps, hops, ex);
                throw;
            }

            connection.OwnJumps(jumps);
            return connection;
        }
        catch
        {
            for (int i = jumps.Count - 1; i >= 0; i--)
            {
                await jumps[i].DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    // Settings are immutable, so a chain cannot lead back into itself.
    private static List<SshClientSettings> Flatten(SshClientSettings settings)
    {
        var hops = new List<SshClientSettings>(settings.JumpHosts);
        SshConnection.Validate(hops[0]);
        while (!hops[0].JumpHosts.IsDefaultOrEmpty)
        {
            hops.InsertRange(0, hops[0].JumpHosts);
            SshConnection.Validate(hops[0]);
        }

        for (int i = 1; i < hops.Count; i++)
        {
            SshConnection.Validate(hops[i]);
        }

        if (settings.OpenTransport is not null || hops.Skip(1).Any(static hop => hop.OpenTransport is not null))
        {
            throw new ArgumentException(
                "Only the first jump host may have its own transport (OpenTransport); the others are reached through the one before.",
                nameof(settings));
        }

        return hops;
    }

    private static bool IsFailure(Exception error) => error is SshException or IOException or SocketException or TimeoutException;

    private static async Task<Stream> FirstTransportAsync(SshClientSettings hop, CancellationToken cancellationToken)
    {
        try
        {
            return await SshConnection.OpenTransportAsync(hop, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsFailure(ex))
        {
            throw new SshJumpHostException(1, hop.Host, hop.Port, ex);
        }
    }

    /// <summary>A stream to <paramref name="target"/> from the last jump host connected.</summary>
    private static async Task<Stream> TunnelAsync(
        List<SshConnection> jumps, List<SshClientSettings> hops, SshClientSettings target, CancellationToken cancellationToken)
    {
        int number = jumps.Count;
        SshClientSettings from = hops[number - 1];
        using var deadline = new CancellationTokenSource(target.ConnectTimeout, target.TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        try
        {
            SshTunnelStream tunnel = await jumps[number - 1].OpenTcpAsync(target.Host, target.Port, linked.Token).ConfigureAwait(false);
            return new JumpTransport(tunnel, number, from.Host, from.Port);
        }
        catch (OperationCanceledException ex) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw Onward(new TimeoutException($"No answer within {target.ConnectTimeout}.", ex));
        }
        catch (Exception ex) when (IsFailure(ex))
        {
            ThrowIfLost(jumps, hops, ex);
            throw Onward(ex);
        }

        SshJumpHostException Onward(Exception error) =>
            new(number, from.Host, from.Port, $"could not open a connection to {target.Host}:{target.Port}", error);
    }

    private static void ThrowIfLost(List<SshConnection> jumps, List<SshClientSettings> hops, Exception error)
    {
        for (int i = 0; i < jumps.Count; i++)
        {
            if (jumps[i].IsClosed)
            {
                throw new SshJumpHostException(i + 1, hops[i].Host, hops[i].Port, "lost its connection", error);
            }
        }
    }
}
