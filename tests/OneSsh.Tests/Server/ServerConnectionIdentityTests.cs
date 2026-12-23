using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

/// <summary>Who a connection is from, what names it and when serving it is over, with our own client over TCP.</summary>
public sealed class ServerConnectionIdentityTests : IDisposable
{
    private readonly ISigningKey _hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
    private readonly ISigningKey _userKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
    private readonly Recorder _audit = new();

    public void Dispose()
    {
        _hostKey.Dispose();
        _userKey.Dispose();
    }

    private sealed class Flag : IDisposable
    {
        public bool Disposed { get; private set; }

        public void Dispose() => Disposed = true;
    }

    private SshServerSettings Settings(ISshAuthenticator authenticator, SshSessionHandler? exec = null) => new()
    {
        HostKeys = [new SshHostKey(_hostKey)],
        Authenticator = authenticator,
        Policy = new SshSessionPolicy { AllowExec = true },
        Exec = exec ?? ((_, _) => Task.FromResult(0)),
        Audit = _audit,
    };

    private Task<SshConnection> ConnectAsync(SshServerSettings settings, IPAddress address, int port) => SshConnection.ConnectAsync(new SshClientSettings
    {
        Host = address.ToString(),
        Port = port,
        UserName = "alice",
        Credentials = [SshCredential.Key(_userKey)],
        HostKeyVerifier = SshHostKeyVerifiers.PublicKey(settings.HostKeys[0].PublicKey),
    }).WaitAsync(Servers.Patience);

    [Fact]
    public async Task TheIPv6WildcardServesIPv4ClientsUnderTheirPlainAddresses()
    {
        if (!Socket.OSSupportsIPv6)
        {
            Assert.Skip("No IPv6 here.");
        }

        string key = "ecdsa-sha2-nistp256 " + Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(_userKey.PublicKey).Blob.Span);
        var admitted = new ConcurrentQueue<EndPoint?>();
        SshServerSettings settings = Settings(SshAuthenticators.AuthorizedKeys(
            (_, _) => ValueTask.FromResult<string?>("from=\"127.0.0.1,::1\" " + key))) with
        {
            AdmitConnection = (info, _) =>
            {
                admitted.Enqueue(info.RemoteEndPoint);
                return ValueTask.FromResult<IDisposable?>(new Flag());
            },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.IPv6Any, 0), settings);

        foreach (IPAddress address in (IPAddress[])[IPAddress.Loopback, IPAddress.IPv6Loopback])
        {
            admitted.Clear();
            _audit.Events.Clear();
            await using SshConnection connection = await ConnectAsync(settings, address, listener.LocalEndPoint.Port);
            SshResult result = await connection.RunAsync("x").WaitAsync(Servers.Patience);
            Assert.Equal(0, result.ExitStatus);
            Assert.Equal(address, Assert.IsType<IPEndPoint>(Assert.Single(admitted)).Address);
            Assert.All(_audit.Events, e => Assert.Equal(address, Assert.IsType<IPEndPoint>(e.RemoteEndPoint).Address));
        }
    }

    [Fact]
    public async Task OneIdNamesAConnectionEverywhere()
    {
        var seen = new ConcurrentQueue<(string Where, string Id)>();
        SshServerSettings settings = Settings(
            new Answering(attempt =>
            {
                seen.Enqueue(("authenticator", attempt.ConnectionId));
                return ValueTask.FromResult(SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName)));
            }),
            (context, _) =>
            {
                seen.Enqueue(("handler", context.ConnectionId));
                return Task.FromResult(0);
            }) with
        {
            AdmitConnection = (info, _) =>
            {
                seen.Enqueue(("admission", info.ConnectionId));
                return ValueTask.FromResult<IDisposable?>(new Flag());
            },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);
        var ids = new HashSet<string>();
        for (int i = 0; i < 2; i++)
        {
            seen.Clear();
            _audit.Events.Clear();
            await using (SshConnection connection = await ConnectAsync(settings, IPAddress.Loopback, listener.LocalEndPoint.Port))
            {
                await connection.RunAsync("x").WaitAsync(Servers.Patience);
                await SshRig.Until(() => _audit.Events.OfType<SshSessionAudit>().Count() == 2, "the audit");
            }

            string id = seen.First().Id;
            Assert.NotEmpty(id);
            Assert.Equal(["admission", "authenticator", "handler"], seen.Select(s => s.Where).Distinct());
            Assert.All(seen, s => Assert.Equal(id, s.Id));
            Assert.All(_audit.Events, e => Assert.Equal(id, e.ConnectionId));
            Assert.True(ids.Add(id), "two connections share an id");
        }
    }

    [Fact]
    public async Task ServingAStreamEndsOnlyWhenItsHandlersHaveAndTheStateIsDisposed()
    {
        var state = new Flag();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SshServerSettings settings = Settings(
            new Answering(a => ValueTask.FromResult(SshAuthenticationResult.Accept(new SshPrincipal(a.UserName) { State = state }))),
            async (_, _) =>
            {
                started.SetResult();
                await release.Task;
                return 0;
            });
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task serving = Task.Run(async () =>
        {
            Socket socket = await listener.AcceptSocketAsync();
            await SshServer.ServeAsync(new NetworkStream(socket, ownsSocket: true), settings);
        });

        SshSession session;
        await using (SshConnection connection = await ConnectAsync(settings, IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port))
        {
            session = await connection.ExecuteAsync("x").WaitAsync(Servers.Patience);
            await started.Task.WaitAsync(Servers.Patience);
        }

        await session.DisposeAsync();

        // The connection is over; the handler, which ignores its cancellation, is not.
        await Task.Delay(500);
        Assert.False(serving.IsCompleted);
        Assert.False(state.Disposed);
        release.SetResult();
        await serving.WaitAsync(Servers.Patience);
        Assert.True(state.Disposed);
    }
}
