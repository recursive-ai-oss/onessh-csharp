using System.IO.Pipelines;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.AspNetCore;

/// <summary>Serves each Kestrel connection as an SSH connection. Kestrel owns listening and the connection's lifetime.</summary>
/// <remarks>
/// <para>The client's address is the connection's, and everything <see cref="SshServer.ServeAsync(Stream, SshServerSettings, System.Net.EndPoint?, CancellationToken)"/>
/// does with settings holds here, including the limits before login, counted per settings instance.</para>
/// <para>When Kestrel begins to shut down, the connection drains: running programs may finish, and Kestrel's shutdown time then
/// aborts it. An aborted or lost connection ends its sessions.</para>
/// </remarks>
public sealed class SshConnectionHandler : ConnectionHandler
{
    // What the client sent before it closed (exit of the last channel, its disconnect) is still processed within this time.
    private static readonly TimeSpan CloseGrace = TimeSpan.FromSeconds(1);

    /// <summary>Creates the handler.</summary>
    /// <exception cref="ArgumentException">There is no host key.</exception>
    public SshConnectionHandler(SshServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.HostKeys.IsDefaultOrEmpty)
        {
            throw new ArgumentException("A server needs at least one host key.", nameof(settings));
        }

        Settings = settings;
    }

    /// <summary>The server's settings.</summary>
    public SshServerSettings Settings { get; }

    /// <summary>Serves one connection until it has closed and its session handlers have returned. How it ended is in the audit
    /// events; an error of the connection is not thrown.</summary>
    public override async Task OnConnectedAsync(ConnectionContext connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var transport = new DuplexPipeStream(connection.Transport);
        using var abort = new CancellationTokenSource();
        using CancellationTokenRegistration closed = connection.ConnectionClosed.UnsafeRegister(
            static source => ((CancellationTokenSource)source!).CancelAfter(CloseGrace), abort);
        CancellationToken stopping = connection.Features.Get<IConnectionLifetimeNotificationFeature>()?.ConnectionClosedRequested ?? default;
        try
        {
            await SshServer.ServeAsync(transport, Settings, connection.RemoteEndPoint, connection.LocalEndPoint, stopping, abort.Token)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (e is SshException or IOException || (e is OperationCanceledException && abort.IsCancellationRequested))
        {
            // Ordinary ends of a connection, which Kestrel would otherwise log as errors of the application.
        }

        // A client that stopped reading would hold the connection open with what is still to be sent.
        if (transport.WriteAbandoned)
        {
            connection.Abort();
        }
    }
}
