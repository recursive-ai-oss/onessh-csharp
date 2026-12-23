using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Connections through jump hosts, each an <c>sshd</c> with keys of its own.</summary>
public class JumpHostTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    [Fact]
    public async Task CommandsRunThroughOneAndTwoJumpHosts()
    {
        await using Chain chain = await Chain.StartAsync();
        SshClientSettings first = chain.Settings(0), second = chain.Settings(1), target = chain.Settings(2);

        foreach (SshClientSettings settings in new[]
        {
            target with { JumpHosts = [first] },
            target with { JumpHosts = [first, second] },
            target with { JumpHosts = [second with { JumpHosts = [first] }] },
        })
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
            SshResult result = await connection.RunAsync("echo $SSH_CONNECTION").WaitAsync(Patience);
            Assert.EndsWith($" {chain.Servers[2].Port}\n", result.StandardOutput);
        }
    }

    [Fact]
    public async Task ClosingTheConnectionClosesEveryHop()
    {
        await using Chain chain = await Chain.StartAsync();
        var transport = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SshClientSettings first = chain.Settings(0) with
        {
            OpenTransport = async token =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(IPAddress.Loopback, chain.Servers[0].Port, token);
                return new Watched(socket, transport);
            },
        };
        SshConnection connection = await SshConnection.ConnectAsync(chain.Settings(2) with { JumpHosts = [first, chain.Settings(1)] }).WaitAsync(Patience);
        Assert.False(transport.Task.IsCompleted);
        await connection.DisposeAsync().AsTask().WaitAsync(Patience);
        Assert.True(transport.Task.IsCompleted);
    }

    [Fact]
    public async Task AFailureNamesTheHopAndKeepsItsType()
    {
        await using Chain chain = await Chain.StartAsync();
        SshClientSettings first = chain.Settings(0), second = chain.Settings(1), target = chain.Settings(2);
        var stranger = SshHostKeyVerifiers.KnownHosts(Path.Combine(chain.Servers[0].Directory, "nothing"));

        SshJumpHostException hop = await Assert.ThrowsAsync<SshJumpHostException>(
            () => SshConnection.ConnectAsync(target with { JumpHosts = [first, second with { HostKeyVerifier = stranger }] }).WaitAsync(Patience));
        Assert.Equal((2, chain.Servers[1].Port), (hop.Hop, hop.Port));
        Assert.IsType<SshHostKeyUnknownException>(hop.InnerException);

        // The target's own failures are its own.
        await Assert.ThrowsAsync<SshHostKeyUnknownException>(
            () => SshConnection.ConnectAsync(target with { HostKeyVerifier = stranger, JumpHosts = [first] }).WaitAsync(Patience));

        hop = await Assert.ThrowsAsync<SshJumpHostException>(
            () => SshConnection.ConnectAsync(target with { JumpHosts = [first with { Credentials = [] }, second] }).WaitAsync(Patience));
        Assert.Equal(1, hop.Hop);
        Assert.IsType<SshAuthenticationException>(hop.InnerException);

        hop = await Assert.ThrowsAsync<SshJumpHostException>(
            () => SshConnection.ConnectAsync(target with { JumpHosts = [first with { Port = 1 }] }).WaitAsync(Patience));
        Assert.Equal(1, hop.Hop);
        Assert.IsType<SocketException>(hop.InnerException);

        hop = await Assert.ThrowsAsync<SshJumpHostException>(
            () => SshConnection.ConnectAsync(target with { Port = 1, JumpHosts = [first, second] }).WaitAsync(Patience));
        Assert.Equal((2, chain.Servers[1].Port), (hop.Hop, hop.Port));
        Assert.Equal(SshChannelOpenFailureReason.ConnectFailed, Assert.IsType<SshChannelOpenException>(hop.InnerException).Reason);
    }

    [Fact]
    public async Task ALostHopIsNamed()
    {
        await using Chain chain = await Chain.StartAsync();
        await using SshConnection connection = await SshConnection.ConnectAsync(
            chain.Settings(2) with { JumpHosts = [chain.Settings(0)] }).WaitAsync(Patience);
        await using SshSession session = await connection.ExecuteAsync("sleep 30").WaitAsync(Patience);
        chain.Servers[0].Kill();
        SshDisconnectedException lost = await Assert.ThrowsAsync<SshDisconnectedException>(
            () => session.WaitForExitAsync().WaitAsync(Patience));
        Assert.Contains("Jump host 1", lost.ToString());
    }

    [Fact]
    public async Task OnlyTheFirstHopMayHaveATransportOfItsOwn()
    {
        var plain = new SshClientSettings { Host = "a", UserName = "u", HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure() };
        SshClientSettings piped = plain with { OpenTransport = _ => throw new InvalidOperationException("not to be called") };
        await Assert.ThrowsAsync<ArgumentException>(() => SshConnection.ConnectAsync(piped with { JumpHosts = [plain] }));
        await Assert.ThrowsAsync<ArgumentException>(() => SshConnection.ConnectAsync(plain with { JumpHosts = [plain, piped] }));
        await Assert.ThrowsAsync<ArgumentException>(() => SshConnection.ConnectAsync(new MemoryStream(), plain with { JumpHosts = [plain] }));
    }

    private sealed class Watched(Socket socket, TaskCompletionSource disposed) : NetworkStream(socket, ownsSocket: true)
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            disposed.TrySetResult();
        }
    }

    private sealed class Chain : IAsyncDisposable
    {
        private readonly List<ISigningKey> _keys = [];

        public List<SshdFixture> Servers { get; } = [];

        public static async Task<Chain> StartAsync()
        {
            var chain = new Chain();
            for (int i = 0; i < 3; i++)
            {
                SshdFixture server = await SshdFixture.StartAsync();
                chain.Servers.Add(server);
                chain._keys.Add(await server.ReadUserKeyAsync());
            }

            return chain;
        }

        public SshClientSettings Settings(int server) => Servers[server].Settings(_keys[server]);

        public async ValueTask DisposeAsync()
        {
            foreach (SshdFixture server in Servers)
            {
                await server.DisposeAsync();
            }

            foreach (ISigningKey key in _keys)
            {
                (key as IDisposable)?.Dispose();
            }
        }
    }
}
