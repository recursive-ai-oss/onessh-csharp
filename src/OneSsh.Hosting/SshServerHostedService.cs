using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Hosting;

/// <summary>A server that starts and stops with the host. Stopping drains it: it accepts no new connection or session, lets
/// running programs finish for as long as the host's shutdown allows (<c>HostOptions.ShutdownTimeout</c>) and then closes what is
/// left. Register it with <c>AddSshServer</c>.</summary>
public sealed class SshServerHostedService : IHostedLifecycleService, IAsyncDisposable
{
    private static readonly Action<ILogger, IPEndPoint, Exception?> LogListening =
        LoggerMessage.Define<IPEndPoint>(LogLevel.Information, new EventId(10, "Listening"), "SSH server listening on {EndPoint}");

    private static readonly Action<ILogger, IPEndPoint, Exception?> LogStopped = LoggerMessage.Define<IPEndPoint>(
        LogLevel.Critical, new EventId(11, "AcceptFailed"), "The SSH server on {EndPoint} stopped accepting connections");

    private readonly ILogger? _logger;
    private readonly IHostApplicationLifetime? _lifetime;
    private readonly SshServerSettings _served;
    private SshServerListener? _listener;
    private Task? _drain;

    /// <summary>Creates the service.</summary>
    /// <param name="endPoint">Where to listen; port 0 picks a free one.</param>
    /// <param name="settings">The server. Connection limits are counted per service.</param>
    /// <param name="loggerFactory">Where audit events go, through an <see cref="SshAuditLogger"/>, before the settings' own sink.
    /// Settings whose sink already is an <see cref="SshAuditLogger"/> are left as they are. Null logs nothing.</param>
    /// <param name="lifetime">Stops the application if the server stops accepting on its own. Null only logs that.</param>
    public SshServerHostedService(IPEndPoint endPoint, SshServerSettings settings, ILoggerFactory? loggerFactory = null,
        IHostApplicationLifetime? lifetime = null)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        ArgumentNullException.ThrowIfNull(settings);
        EndPoint = endPoint;
        Settings = settings;
        _lifetime = lifetime;
        _logger = loggerFactory?.CreateLogger("RecursiveAI.OneSsh.Server");
        _served = loggerFactory is null || settings.Audit is SshAuditLogger
            ? settings
            : settings with { Audit = new SshAuditLogger(loggerFactory.CreateLogger(SshAuditLogger.Category), settings.Audit) };
    }

    /// <summary>Where to listen.</summary>
    public IPEndPoint EndPoint { get; }

    /// <summary>Where it listens, with the port chosen when zero was asked for; null before it has started.</summary>
    public IPEndPoint? LocalEndPoint => _listener?.LocalEndPoint;

    /// <summary>The server's settings.</summary>
    public SshServerSettings Settings { get; }

    /// <summary>Starts listening.</summary>
    /// <exception cref="ArgumentException">There is no host key, or the server limits are inconsistent.</exception>
    /// <exception cref="IOException">The end point cannot be listened on, for example because the port is in use.</exception>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            _listener = await SshServer.ListenAsync(EndPoint, _served, cancellationToken).ConfigureAwait(false);
        }
        catch (SocketException e)
        {
            throw new IOException($"The SSH server cannot listen on {EndPoint}: {e.Message}", e);
        }

        if (_logger is not null)
        {
            LogListening(_logger, _listener.LocalEndPoint, null);
        }

        _ = WatchAsync(_listener);
    }

    /// <summary>Stops accepting and drains; cancelling the token closes what is left.</summary>
    public Task StopAsync(CancellationToken cancellationToken) => Drain(cancellationToken);

    // Called for every service before any is stopped: all servers drain at once, sharing the shutdown time.
    Task IHostedLifecycleService.StoppingAsync(CancellationToken cancellationToken)
    {
        _ = Drain(cancellationToken);
        return Task.CompletedTask;
    }

    Task IHostedLifecycleService.StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    Task IHostedLifecycleService.StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    Task IHostedLifecycleService.StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Closes the server and its connections at once, if it has not been stopped.</summary>
    public ValueTask DisposeAsync() => _listener?.DisposeAsync() ?? ValueTask.CompletedTask;

    private Task Drain(CancellationToken cancellationToken) => _drain ??= _listener?.DrainAsync(cancellationToken) ?? Task.CompletedTask;

    private async Task WatchAsync(SshServerListener listener)
    {
        try
        {
            await listener.Completion.ConfigureAwait(false);
        }
        catch (Exception e)
        {
            if (_logger is not null)
            {
                LogStopped(_logger, listener.LocalEndPoint, e);
            }

            _lifetime?.StopApplication();
        }
    }
}
