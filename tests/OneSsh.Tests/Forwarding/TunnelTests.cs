using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Streams opened through a server: against <c>sshd</c>, and against a scripted server for what it will not do.</summary>
public class TunnelTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task BytesGoBothWaysAndEachDirectionEndsOnItsOwn()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer tcp = EchoServer.Tcp();
        string path = Path.Combine(server.Directory, "echo.sock");
        await using EchoServer unix = EchoServer.Unix(path);

        await using (SshTunnelStream stream = await connection.OpenTcpAsync("127.0.0.1", tcp.Port).WaitAsync(Patience))
        {
            await EchoServer.RoundTripAsync(stream, 5 * 1024 * 1024, stream.CompleteWrites);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await stream.WriteAsync(new byte[1]));
        }

        await using (SshTunnelStream stream = await connection.OpenUnixSocketAsync(path).WaitAsync(Patience))
        {
            await EchoServer.RoundTripAsync(stream, 1024 * 1024, stream.CompleteWrites);
        }
    }

    [Fact]
    public async Task AStreamNobodyReadsDoesNotHoldUpAnother()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer echo = EchoServer.Tcp();

        await using SshTunnelStream stalled = await connection.OpenTcpAsync("127.0.0.1", echo.Port).WaitAsync(Patience);
        using var stop = new CancellationTokenSource();
        Task filling = stalled.WriteAsync(new byte[32 * 1024 * 1024], stop.Token).AsTask();

        await using SshTunnelStream other = await connection.OpenTcpAsync("127.0.0.1", echo.Port).WaitAsync(Patience);
        await EchoServer.RoundTripAsync(other, 8 * 1024 * 1024, other.CompleteWrites);
        Assert.False(filling.IsCompleted);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => filling);
    }

    [Fact]
    public async Task ARefusedConnectionSaysWhyAndLeavesTheConnectionUsable()
    {
        int closed;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            closed = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        await using SshdFixture server = await SshdFixture.StartAsync($"PermitOpen 127.0.0.1:{closed}");
        await using SshConnection connection = await server.ConnectAsync();

        SshChannelOpenException failed = await Assert.ThrowsAsync<SshChannelOpenException>(
            () => connection.OpenTcpAsync("127.0.0.1", closed).WaitAsync(Patience));
        Assert.Equal(("direct-tcpip", SshChannelOpenFailureReason.ConnectFailed), (failed.ChannelType, failed.Reason));

        SshChannelOpenException forbidden = await Assert.ThrowsAsync<SshChannelOpenException>(
            () => connection.OpenTcpAsync("127.0.0.1", server.Port).WaitAsync(Patience));
        Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, forbidden.Reason);

        Assert.Equal("ok\n", (await connection.RunAsync("echo ok").WaitAsync(Patience)).StandardOutput);
    }

    [Fact]
    public async Task ALostConnectionIsNotTheEndOfTheData()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer echo = EchoServer.Tcp();
        await using SshTunnelStream stream = await connection.OpenTcpAsync("127.0.0.1", echo.Port).WaitAsync(Patience);
        await stream.WriteAsync("hello"u8.ToArray());
        byte[] buffer = new byte[5];
        await stream.ReadExactlyAsync(buffer).AsTask().WaitAsync(Patience);

        Task<int> reading = stream.ReadAsync(buffer).AsTask();
        server.Kill();
        await Assert.ThrowsAsync<SshDisconnectedException>(() => reading.WaitAsync(Patience));
    }

    [Fact]
    public async Task AServerThatNeverAnswersDoesNotHoldTheCallerPastItsToken()
    {
        var engine = new FakeEngine { HoldOpen = true };
        var settings = new SshClientSettings { Host = "example.test", UserName = "u", HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure() };
        await using SshConnection connection = await SshConnection.ConnectAsync(engine, new LoopbackStream(), settings, default).WaitAsync(Patience);
        using var stop = new CancellationTokenSource();
        Task<SshTunnelStream> opening = connection.OpenTcpAsync("db", 5432, stop.Token);
        Assert.False(opening.IsCompleted);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening.WaitAsync(Patience));
    }
}
