using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Hosting;

/// <summary>Registers SSH servers with the host.</summary>
public static class SshServerServiceCollectionExtensions
{
    /// <summary>Adds a server that starts and stops with the host (<see cref="SshServerHostedService"/>). Call it once for each
    /// server.</summary>
    public static IServiceCollection AddSshServer(this IServiceCollection services, IPEndPoint endPoint, SshServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return services.AddSshServer(endPoint, _ => settings);
    }

    /// <summary>The same, with settings built from the application's services when the host starts.</summary>
    public static IServiceCollection AddSshServer(this IServiceCollection services, IPEndPoint endPoint,
        Func<IServiceProvider, SshServerSettings> settings)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(endPoint);
        ArgumentNullException.ThrowIfNull(settings);

        // Not AddHostedService, which keeps one registration per type.
        return services.AddSingleton<IHostedService>(provider => new SshServerHostedService(
            endPoint, settings(provider), provider.GetService<ILoggerFactory>(), provider.GetService<IHostApplicationLifetime>()));
    }
}
