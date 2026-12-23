using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.AspNetCore;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Hosting;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

/// <summary>Servers under the generic host and on Kestrel.</summary>
public sealed class AdapterTests : IDisposable
{
    private const string Password = "password-never-logged-7f3a";

    private readonly ISigningKey _hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
    private readonly Logs _logs = new();
    private readonly Recorder _audit = new();
    private readonly Owned _state = new();
    private readonly ConcurrentQueue<EndPoint?> _admitted = new();
    private readonly TaskCompletionSource _running = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _finish = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _cancelled = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Dispose() => _hostKey.Dispose();

    // "echo" copies input to output; "wait" holds its session until the test lets it finish; anything else prints itself.
    private async Task<int> ExecAsync(SshSessionContext session, CancellationToken cancellationToken)
    {
        switch (session.Command)
        {
            case "echo":
                await session.StandardInput.CopyToAsync(session.StandardOutput, cancellationToken);
                return 0;
            case "wait":
                _running.TrySetResult();
                try
                {
                    await _finish.Task.WaitAsync(cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    _cancelled.TrySetResult();
                    throw;
                }

                await session.StandardOutput.WriteAsync("finished"u8.ToArray(), cancellationToken);
                return 0;
            default:
                await session.StandardOutput.WriteAsync(session.CommandBytes!.Value, cancellationToken);
                return 0;
        }
    }

    private SshServerSettings Settings() => new()
    {
        HostKeys = [new SshHostKey(_hostKey)],
        Authenticator = SshAuthenticators.Password((user, password, _) => ValueTask.FromResult(
            password.Span.SequenceEqual(Encoding.UTF8.GetBytes(Password)) ? new SshPrincipal(user) { State = _state } : null)),
        Policy = new SshSessionPolicy { AllowExec = true },
        Exec = ExecAsync,
        Audit = _audit,
        AdmitConnection = (info, _) =>
        {
            _admitted.Enqueue(info.RemoteEndPoint);
            return ValueTask.FromResult<IDisposable?>(new Owned());
        },
    };

    private static async Task<SshConnection> ConnectAsync(int port, string password = Password, string user = "alice")
    {
        return await SshConnection.ConnectAsync(new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = port,
            UserName = user,
            Credentials = [SshCredential.Password(password)],
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
        }).WaitAsync(Servers.Patience);
    }

    private async Task<(IHost Host, int Port)> HostAsync(SshServerSettings settings, TimeSpan? shutdown = null)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders().SetMinimumLevel(LogLevel.Trace).AddProvider(_logs);
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = shutdown ?? TimeSpan.FromSeconds(30));
        builder.Services.AddSingleton(settings);
        builder.Services.AddSshServer(new IPEndPoint(IPAddress.Loopback, 0), services => services.GetRequiredService<SshServerSettings>());
        IHost host = builder.Build();
        await host.StartAsync().WaitAsync(Servers.Patience);
        return (host, host.Services.GetServices<IHostedService>().OfType<SshServerHostedService>().Single().LocalEndPoint!.Port);
    }

    private async Task<(WebApplication App, int Ssh, Uri Http)> KestrelAsync(SshServerSettings settings, TimeSpan? shutdown = null)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders().SetMinimumLevel(LogLevel.Information).AddProvider(_logs);
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = shutdown ?? TimeSpan.FromSeconds(30));
        builder.Services.AddSingleton(settings);

        // Kestrel does not say which port it chose for which endpoint, so the handler's connections are counted on a fixed one.
        int port = FreePort();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, port, listen => listen.UseConnectionHandler<SshConnectionHandler>());
            kestrel.Listen(IPAddress.Loopback, 0);
        });
        WebApplication app = builder.Build();
        app.MapGet("/", () => "http too");
        await app.StartAsync().WaitAsync(Servers.Patience);
        string http = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses
            .Single(a => !a.EndsWith($":{port}", StringComparison.Ordinal));
        return (app, port, new Uri(http));
    }

    private static int FreePort()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SshRunsCommandsAndShutdownLetsAnOpenSessionFinish(bool kestrel)
    {
        using var rig = new SshRig();
        SshServerSettings settings = rig.Settings(new SshSessionPolicy { AllowExec = true }) with { Exec = ExecAsync, Audit = _audit };
        IHost app;
        int port;
        if (kestrel)
        {
            (WebApplication web, port, Uri url) = await KestrelAsync(settings);
            app = web;
            using var http = new HttpClient();
            Assert.Equal("http too", await http.GetStringAsync(url));
        }
        else
        {
            (app, port) = await HostAsync(settings);
        }

        using (app)
        {
            var ran = await rig.RunAsync(port, [], "hello");
            Assert.Equal((0, "hello"), (ran.Code, ran.Output));

            var open = rig.Start(port, [], "wait");
            await _running.Task.WaitAsync(Servers.Patience);
            Task stopping = app.StopAsync();
            await Task.Delay(300);
            Assert.False(stopping.IsCompleted);
            _finish.SetResult();
            var done = await open.ExitAsync();
            Assert.Equal((0, "finished"), (done.Code, done.Output));
            await stopping.WaitAsync(Servers.Patience);
        }

        Assert.Contains(_audit.Events.OfType<SshSessionAudit>(), s => s.RemoteEndPoint is IPEndPoint ip && ip.Address.Equals(IPAddress.Loopback));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ShutdownTimeEndsASessionThatDoesNotFinishAndItsStateIsDisposed(bool kestrel)
    {
        IHost app;
        int port;
        if (kestrel)
        {
            (app, port, _) = await KestrelAsync(Settings(), TimeSpan.FromSeconds(2));
        }
        else
        {
            (app, port) = await HostAsync(Settings(), TimeSpan.FromSeconds(2));
        }

        using (app)
        await using (SshConnection connection = await ConnectAsync(port))
        {
            SshSession session = await connection.ExecuteAsync("wait");
            await _running.Task.WaitAsync(Servers.Patience);

            await app.StopAsync().WaitAsync(Servers.Patience);

            await _cancelled.Task.WaitAsync(Servers.Patience);
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await session.StandardOutput.CopyToAsync(Stream.Null).WaitAsync(Servers.Patience);
                Assert.NotNull((await session.WaitForExitAsync().WaitAsync(Servers.Patience)).Status);
                throw new InvalidOperationException("the session ended normally");
            });
            await SshRig.Until(() => _state.Count == 1, "the principal's state");
        }

        Assert.Equal(IPAddress.Loopback, Assert.IsType<IPEndPoint>(Assert.Single(_admitted)).Address);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALostClientEndsItsSessionAndLargeDataGoesBothWays(bool kestrel)
    {
        IHost app;
        int port;
        if (kestrel)
        {
            (app, port, _) = await KestrelAsync(Settings());
        }
        else
        {
            (app, port) = await HostAsync(Settings());
        }

        using (app)
        {
            await using (SshConnection connection = await ConnectAsync(port))
            {
                // More than every buffer on the way holds, read late: the sender has to wait.
                byte[] data = RandomNumberGenerator.GetBytes(8 * 1024 * 1024);
                SshSession echo = await connection.ExecuteAsync("echo");
                Task sending = Task.Run(async () =>
                {
                    await echo.StandardInput.WriteAsync(data);
                    await echo.StandardInput.DisposeAsync();
                });
                await Task.Delay(200);
                var back = new MemoryStream();
                await echo.StandardOutput.CopyToAsync(back).WaitAsync(Servers.Patience);
                await sending.WaitAsync(Servers.Patience);
                Assert.True(back.ToArray().AsSpan().SequenceEqual(data));

                await connection.ExecuteAsync("wait");
                await _running.Task.WaitAsync(Servers.Patience);
            }

            await _cancelled.Task.WaitAsync(Servers.Patience);
            await SshRig.Until(() => _state.Count == 1, "the principal's state");
            await app.StopAsync().WaitAsync(Servers.Patience);
        }
    }

    [Fact]
    public async Task NothingSecretIsLoggedAndAuditEventsStillReachTheApplication()
    {
        const string Marker = "marker-never-logged-91c4";
        (IHost app, int port) = await HostAsync(Settings());
        using (app)
        {
            await Assert.ThrowsAsync<SshAuthenticationException>(() => ConnectAsync(port, "wrong-" + Password));
            await using (SshConnection connection = await ConnectAsync(port))
            {
                Assert.Equal("echo " + Marker, (await connection.RunAsync("echo " + Marker)).StandardOutput);
                SshSession echo = await connection.ExecuteAsync("echo");
                await echo.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(Marker));
                await echo.StandardInput.DisposeAsync();
                await echo.StandardOutput.CopyToAsync(Stream.Null);
                await echo.WaitForExitAsync();
            }

            await app.StopAsync().WaitAsync(Servers.Patience);
        }

        string log = string.Join('\n', _logs.Entries.Select(e => e.Message + string.Join(' ', e.Values)));
        Assert.DoesNotContain(Password, log, StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, log, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(Password)), log, StringComparison.Ordinal);
        Assert.Contains(_logs.Entries, e => e is { Level: LogLevel.Warning } && e.Message.StartsWith("Authentication rejected", StringComparison.Ordinal));
        Assert.Contains(_logs.Entries, e => e is { Level: LogLevel.Information } && e.Message.StartsWith("Authentication accepted", StringComparison.Ordinal));
        Assert.Contains(_logs.Entries, e => e.Message.Contains("(not logged)", StringComparison.Ordinal));
        Assert.Contains(_audit.Events.OfType<SshAuthenticationAudit>(), a => a.Accepted);
    }

    [Fact]
    public void TextFromAClientCannotForgeALogLine()
    {
        using ILoggerFactory factory = LoggerFactory.Create(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(_logs));
        var sink = new SshAuditLogger(factory.CreateLogger("test"));
        string hostile = "a\"\r\n\u001b[2K\u2028\u202e\\b" + new string('x', 5000);

        sink.Record(new SshAuthenticationAudit(DateTimeOffset.UnixEpoch, "id", null, hostile, hostile, null, false) { Refusal = hostile });
        sink.Record(new SshRefusalAudit(DateTimeOffset.UnixEpoch, "id", null, hostile, hostile, hostile) { Target = hostile });

        Assert.Equal(2, _logs.Entries.Count);
        foreach (Logs.Entry entry in _logs.Entries)
        {
            foreach (string text in entry.Values.Select(v => v ?? "").Append(entry.Message))
            {
                Assert.DoesNotContain(text, c => char.IsControl(c) || c is '\u2028' or '\u202e');
                Assert.True(text.Length < 4000);
            }

            Assert.Contains(@"a\""\u{D}\u{A}\u{1B}[2K\u{2028}\u{202E}\\b", entry.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task AServerThatCannotStartStopsTheStartWithAClearError()
    {
        using var taken = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        var endPoint = (IPEndPoint)taken.LocalEndpoint;

        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddSshServer(new IPEndPoint(IPAddress.Loopback, 0), Settings());
        builder.Services.AddSshServer(endPoint, Settings());
        using (IHost host = builder.Build())
        {
            Assert.Equal(2, host.Services.GetServices<IHostedService>().OfType<SshServerHostedService>().Count());
            IOException error = await Assert.ThrowsAsync<IOException>(() => host.StartAsync());
            Assert.Contains($"cannot listen on {endPoint}", error.Message, StringComparison.Ordinal);
        }

        SshServerSettings keyless = Settings() with { HostKeys = [] };
        builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddSshServer(new IPEndPoint(IPAddress.Loopback, 0), keyless);
        using (IHost host = builder.Build())
        {
            ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(() => host.StartAsync());
            Assert.Contains("host key", error.Message, StringComparison.Ordinal);
        }

        Assert.Throws<ArgumentException>(() => new SshConnectionHandler(keyless));
    }

    private sealed class Owned : IDisposable
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Dispose() => Interlocked.Increment(ref _count);
    }

    private sealed class Logs : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<Entry> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Enqueue(new Entry(logLevel, formatter(state, exception) + exception,
                state is IEnumerable<KeyValuePair<string, object?>> values
                    ? [.. values.Where(v => v.Key != "{OriginalFormat}").Select(v => v.Value?.ToString())]
                    : []));

        public void Dispose()
        {
        }

        public sealed record Entry(LogLevel Level, string Message, ImmutableArray<string?> Values);
    }
}
