using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Local, remote and dynamic forwards against <c>sshd</c>.</summary>
public class ForwardTests
{
    private const int Payload = 2 * 1024 * 1024;
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);
    private static readonly IPEndPoint AnyLoopbackPort = new(IPAddress.Loopback, 0);

    [Fact]
    public async Task ALocalForwardCarriesEveryKindOfSocketBothWays()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer tcp = EchoServer.Tcp();
        string remote = Path.Combine(server.Directory, "remote.sock");
        await using EchoServer unix = EchoServer.Unix(remote);
        string local = Path.Combine(server.Directory, "local.sock");

        await using (SshForward forward = await connection.ForwardLocalAsync(AnyLoopbackPort, "127.0.0.1", tcp.Port))
        {
            Assert.Equal(forward.BoundPort, ((IPEndPoint)forward.BoundEndPoint).Port);
            await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => RoundTripAsync(forward.BoundEndPoint)));
        }

        await using (SshForward forward = await connection.ForwardLocalAsync(AnyLoopbackPort, remote))
        {
            await RoundTripAsync(forward.BoundEndPoint);
        }

        await using (SshForward forward = await connection.ForwardLocalAsync(new UnixDomainSocketEndPoint(local), "127.0.0.1", tcp.Port))
        {
            Assert.Equal(0, forward.BoundPort);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, OperatingSystem.IsWindows() ? default : File.GetUnixFileMode(local));
            await RoundTripAsync(forward.BoundEndPoint);
        }

        Assert.False(File.Exists(local));
    }

    // A timer refuses more than some 49 days; a time limit a caller sets may be longer.
    [Fact]
    public async Task AConnectTimeoutLongerThanATimerTakesIsNoError()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync(change: s => s with { ConnectTimeout = TimeSpan.MaxValue });
        await using EchoServer tcp = EchoServer.Tcp();

        await using (SshForward local = await connection.ForwardLocalAsync(AnyLoopbackPort, "127.0.0.1", tcp.Port))
        {
            await RoundTripAsync(local.BoundEndPoint);
        }

        await using SshForward remote = await connection.ForwardRemoteAsync("127.0.0.1", 0, "127.0.0.1", tcp.Port).WaitAsync(Patience);
        await RoundTripAsync(new IPEndPoint(IPAddress.Loopback, remote.BoundPort));
    }

    [Fact]
    public async Task ARefusedDestinationEndsThatConnectionOnly()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using SshForward forward = await connection.ForwardLocalAsync(AnyLoopbackPort, "127.0.0.1", TestPorts.Free());

        for (int i = 0; i < 3; i++)
        {
            using Socket client = await ConnectAsync(forward.BoundEndPoint);
            await AssertResetAsync(client);
        }

        Assert.False(forward.Completion.IsCompleted);
    }

    [Fact]
    public async Task ARemoteForwardReportsItsPortServesItAndStops()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer tcp = EchoServer.Tcp();
        string local = Path.Combine(server.Directory, "local.sock");
        await using EchoServer unix = EchoServer.Unix(local);
        string remote = Path.Combine(server.Directory, "remote.sock");

        SshForward first = await connection.ForwardRemoteAsync("127.0.0.1", 0, "127.0.0.1", tcp.Port).WaitAsync(Patience);
        SshForward second = await connection.ForwardRemoteAsync("localhost", 0, new UnixDomainSocketEndPoint(local)).WaitAsync(Patience);
        Assert.True(first.BoundPort > 0 && second.BoundPort > 0 && first.BoundPort != second.BoundPort);
        var listening = new IPEndPoint(IPAddress.Loopback, first.BoundPort);
        await Task.WhenAll(RoundTripAsync(listening), RoundTripAsync(listening), RoundTripAsync(new IPEndPoint(IPAddress.Loopback, second.BoundPort)));

        await using (SshForward socket = await connection.ForwardRemoteAsync(remote, new IPEndPoint(IPAddress.Loopback, tcp.Port)).WaitAsync(Patience))
        {
            await RoundTripAsync(new UnixDomainSocketEndPoint(remote));
        }

        await first.DisposeAsync().AsTask().WaitAsync(Patience);
        await second.DisposeAsync().AsTask().WaitAsync(Patience);
        Assert.True(first.Completion.IsCompletedSuccessfully);
        await Assert.ThrowsAsync<SocketException>(() => ConnectAsync(listening));
        await Assert.ThrowsAsync<SocketException>(() => ConnectAsync(new UnixDomainSocketEndPoint(remote)));

        // The same port can be asked for again.
        // The server chose it, from the range other sockets take theirs from: one may hold it for a moment.
        SshForward? reopened = null;
        for (int attempt = 1; reopened is null; attempt++)
        {
            try
            {
                reopened = await connection.ForwardRemoteAsync("127.0.0.1", listening.Port, "127.0.0.1", TestPorts.Free()).WaitAsync(Patience);
            }
            catch (SshRequestRefusedException) when (attempt < 20)
            {
                await Task.Delay(100);
            }
        }

        await using SshForward again = reopened;
        using Socket refused = await ConnectAsync(listening);
        await AssertEndedAsync(refused);
        Assert.False(again.Completion.IsCompleted);
    }

    [Fact]
    public async Task ARefusedRemoteForwardIsATypedError()
    {
        await using SshdFixture server = await SshdFixture.StartAsync("AllowTcpForwarding local\nAllowStreamLocalForwarding local");
        await using SshConnection connection = await server.ConnectAsync();
        SshRequestRefusedException refused = await Assert.ThrowsAsync<SshRequestRefusedException>(
            () => connection.ForwardRemoteAsync("127.0.0.1", 0, "127.0.0.1", 1).WaitAsync(Patience));
        Assert.Equal("tcpip-forward", refused.RequestType);
        refused = await Assert.ThrowsAsync<SshRequestRefusedException>(
            () => connection.ForwardRemoteAsync(Path.Combine(server.Directory, "r.sock"), new IPEndPoint(IPAddress.Loopback, 1)).WaitAsync(Patience));
        Assert.Equal("streamlocal-forward@openssh.com", refused.RequestType);
    }

    [Theory]
    [InlineData("socks4")]
    [InlineData("socks4a")]
    [InlineData("socks5-address")]
    [InlineData("socks5-name")]
    public async Task ADynamicForwardConnectsWhereTheClientSays(string kind)
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer echo = EchoServer.Tcp();
        await using SshForward forward = await connection.ForwardDynamicAsync(AnyLoopbackPort);

        using (Socket client = await ConnectAsync(forward.BoundEndPoint))
        {
            Assert.True(await SocksAsync(client, kind, echo.Port));
            await RoundTripAsync(client);
        }

        using (Socket client = await ConnectAsync(forward.BoundEndPoint))
        {
            Assert.False(await SocksAsync(client, kind, TestPorts.Free()));
            await AssertEndedAsync(client);
        }

        Assert.False(forward.Completion.IsCompleted);
    }

    [Fact]
    public async Task ASocksClientThatDoesNotFinishIsDropped()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync(change: s => s with { ConnectTimeout = TimeSpan.FromSeconds(2) });
        await using SshForward forward = await connection.ForwardDynamicAsync(AnyLoopbackPort);

        using Socket silent = await ConnectAsync(forward.BoundEndPoint);
        using Socket half = await ConnectAsync(forward.BoundEndPoint);
        await half.SendAsync(new byte[] { 5, 1 });
        using Socket garbage = await ConnectAsync(forward.BoundEndPoint);
        await garbage.SendAsync("GET / HTTP/1.1\r\n\r\n"u8.ToArray());
        await Task.WhenAll(AssertEndedAsync(silent), AssertEndedAsync(half), AssertEndedAsync(garbage));
        Assert.False(forward.Completion.IsCompleted);
    }

    [Fact]
    public async Task ALostConnectionResetsForwardedSocketsAndFaultsTheForward()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using SshConnection connection = await server.ConnectAsync();
        await using EchoServer echo = EchoServer.Tcp();
        await using SshForward forward = await connection.ForwardLocalAsync(AnyLoopbackPort, "127.0.0.1", echo.Port);
        using Socket client = await ConnectAsync(forward.BoundEndPoint);
        await client.SendAsync("x"u8.ToArray());
        Assert.Equal(1, await client.ReceiveAsync(new byte[1]).WaitAsync(Patience));

        server.Kill();
        await AssertResetAsync(client);
        await Assert.ThrowsAsync<SshDisconnectedException>(() => forward.Completion.WaitAsync(Patience));
        await Assert.ThrowsAsync<SocketException>(() => ConnectAsync(forward.BoundEndPoint));
    }

    [Fact]
    public async Task DisposingResetsItsConnectionsAndTheOneLineCallDisconnects()
    {
        await using SshdFixture server = await SshdFixture.StartAsync();
        await using EchoServer echo = EchoServer.Tcp();
        var environment = new SshEnvironment(name => name switch { "HOME" => server.Home, "USER" => Environment.UserName, _ => null });
        SshConnection? owned = null;
        SshForward forward = await Ssh.ForwardAsync(
            $"ssh://127.0.0.1:{server.Port}",
            environment,
            connection => (owned = connection).ForwardLocalAsync(AnyLoopbackPort, "127.0.0.1", echo.Port),
            CancellationToken.None).WaitAsync(Patience);
        using Socket client = await ConnectAsync(forward.BoundEndPoint);
        await client.SendAsync("x"u8.ToArray());
        Assert.Equal(1, await client.ReceiveAsync(new byte[1]).WaitAsync(Patience));

        await forward.DisposeAsync().AsTask().WaitAsync(Patience);
        await AssertResetAsync(client);
        Assert.True(forward.Completion.IsCompletedSuccessfully);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => owned!.RunAsync("true"));
    }

    private static async Task<Socket> ConnectAsync(EndPoint endPoint)
    {
        var socket = endPoint is UnixDomainSocketEndPoint
            ? new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified)
            : new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(endPoint).WaitAsync(Patience);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task RoundTripAsync(EndPoint endPoint)
    {
        using Socket socket = await ConnectAsync(endPoint);
        await RoundTripAsync(socket);
    }

    private static async Task RoundTripAsync(Socket socket)
    {
        await using var stream = new NetworkStream(socket);
        await EchoServer.RoundTripAsync(stream, Payload, () => socket.Shutdown(SocketShutdown.Send));
    }

    /// <summary>The connection was cut, not ended: a clean end would let part of the data pass for all of it.</summary>
    private static Task AssertResetAsync(Socket socket) => RecursiveAI.OneSsh.Tests.SocketAbortTests.AssertCutAsync(socket);

    private static async Task AssertEndedAsync(Socket socket)
    {
        byte[] buffer = new byte[64];
        try
        {
            while (await socket.ReceiveAsync(buffer).WaitAsync(Patience) > 0)
            {
            }
        }
        catch (SocketException)
        {
        }
    }

    private static async Task<bool> SocksAsync(Socket socket, string kind, int port)
    {
        byte high = (byte)(port >> 8), low = (byte)port;
        await using var stream = new NetworkStream(socket);
        using var deadline = new CancellationTokenSource(Patience);
        if (kind.StartsWith("socks4", StringComparison.Ordinal))
        {
            byte[] request = kind == "socks4"
                ? [4, 1, high, low, 127, 0, 0, 1, (byte)'u', 0]
                : [4, 1, high, low, 0, 0, 0, 1, 0, .. "localhost"u8, 0];
            await stream.WriteAsync(request, deadline.Token);
            byte[] answer = new byte[8];
            await stream.ReadExactlyAsync(answer, deadline.Token);
            Assert.Equal(0, answer[0]);
            return answer[1] == 90;
        }

        await stream.WriteAsync(new byte[] { 5, 1, 0 }, deadline.Token);
        byte[] method = new byte[2];
        await stream.ReadExactlyAsync(method, deadline.Token);
        Assert.Equal([5, 0], method);
        byte[] connect = kind == "socks5-address"
            ? [5, 1, 0, 1, 127, 0, 0, 1, high, low]
            : [5, 1, 0, 3, 9, .. "localhost"u8, high, low];
        await stream.WriteAsync(connect, deadline.Token);
        byte[] reply = new byte[10];
        await stream.ReadExactlyAsync(reply, deadline.Token);
        return reply[1] == 0;
    }
}
