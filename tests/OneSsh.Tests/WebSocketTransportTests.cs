using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

public sealed class WebSocketTransportTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(60);

    [Fact]
    public async Task SplitAndJoinedMessagesReadAsOneStream()
    {
        (WebSocket near, WebSocket far, _, _) = Pair();
        await using Stream stream = SshWebSocket.ToStream(near);
        byte[] sent = RandomNumberGenerator.GetBytes(1000);
        await far.SendAsync(sent.AsMemory(0, 1), WebSocketMessageType.Binary, true, default);
        await far.SendAsync(ReadOnlyMemory<byte>.Empty, WebSocketMessageType.Binary, true, default);
        await far.SendAsync(sent.AsMemory(1, 9), WebSocketMessageType.Binary, false, default);
        await far.SendAsync(sent.AsMemory(10), WebSocketMessageType.Binary, true, default);

        var received = new byte[sent.Length];
        Assert.Equal(1, await stream.ReadAsync(received.AsMemory(0, 1)));
        await stream.ReadExactlyAsync(received.AsMemory(1)).AsTask().WaitAsync(Wait);
        Assert.Equal(sent, received);
    }

    [Fact]
    public async Task ALargeWriteIsSentInMessagesOfAtMost64KiB()
    {
        (WebSocket near, WebSocket far, _, _) = Pair();
        await using Stream stream = SshWebSocket.ToStream(near);
        byte[] sent = RandomNumberGenerator.GetBytes(300_000);
        Task writing = stream.WriteAsync(sent).AsTask();
        var received = new MemoryStream();
        var buffer = new byte[sent.Length];
        while (received.Length < sent.Length)
        {
            var message = new MemoryStream();
            ValueWebSocketReceiveResult part;
            do
            {
                part = await far.ReceiveAsync(buffer.AsMemory(), default).AsTask().WaitAsync(Wait);
                Assert.Equal(WebSocketMessageType.Binary, part.MessageType);
                message.Write(buffer, 0, part.Count);
            }
            while (!part.EndOfMessage);

            Assert.InRange(message.Length, 1, 64 * 1024);
            message.WriteTo(received);
        }

        await writing;
        Assert.Equal(sent, received.ToArray());
    }

    [Theory]
    [InlineData(WebSocketCloseStatus.NormalClosure, false)]
    [InlineData(WebSocketCloseStatus.InternalServerError, true)]
    public async Task OnlyANormalCloseEndsTheStream(WebSocketCloseStatus status, bool fails)
    {
        (WebSocket near, WebSocket far, _, _) = Pair();
        await using Stream stream = SshWebSocket.ToStream(near);
        await far.SendAsync(new byte[] { 1, 2, 3 }, WebSocketMessageType.Binary, true, default);
        await far.CloseOutputAsync(status, null, default);

        // What came before the close is delivered first.
        var buffer = new byte[10];
        Assert.Equal(3, await stream.ReadAsync(buffer).AsTask().WaitAsync(Wait));
        if (fails)
        {
            await Assert.ThrowsAsync<IOException>(() => stream.ReadAsync(buffer).AsTask().WaitAsync(Wait));
        }
        else
        {
            Assert.Equal(0, await stream.ReadAsync(buffer).AsTask().WaitAsync(Wait));
        }
    }

    [Fact]
    public async Task ADroppedSocketAndATextMessageThrow()
    {
        (WebSocket near, _, _, Stream farTransport) = Pair();
        await using (Stream stream = SshWebSocket.ToStream(near))
        {
            await farTransport.DisposeAsync();
            await Assert.ThrowsAsync<IOException>(() => stream.ReadAsync(new byte[10]).AsTask().WaitAsync(Wait));
        }

        (near, WebSocket far, _, _) = Pair();
        await using Stream text = SshWebSocket.ToStream(near);
        await far.SendAsync("hello"u8.ToArray(), WebSocketMessageType.Text, true, default);
        await Assert.ThrowsAsync<IOException>(() => text.ReadAsync(new byte[10]).AsTask().WaitAsync(Wait));
    }

    [Fact]
    public async Task CancellingAReadKeepsTheSocketAndDisposalClosesItCleanly()
    {
        (WebSocket near, WebSocket far, _, _) = Pair();
        Stream stream = SshWebSocket.ToStream(near);
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadAsync(new byte[10], cancel.Token).AsTask());

        await far.SendAsync(new byte[] { 7 }, WebSocketMessageType.Binary, true, default);
        var buffer = new byte[10];
        Assert.Equal(1, await stream.ReadAsync(buffer).AsTask().WaitAsync(Wait));

        Task<WebSocketReceiveResult> closing = far.ReceiveAsync(new ArraySegment<byte>(buffer), default);
        Task disposing = stream.DisposeAsync().AsTask();
        WebSocketReceiveResult close = await closing.WaitAsync(Wait);
        Assert.Equal(WebSocketMessageType.Close, close.MessageType);
        Assert.Equal(WebSocketCloseStatus.NormalClosure, close.CloseStatus);
        await far.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, default);
        await disposing.WaitAsync(Wait);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.ReadAsync(buffer).AsTask());
    }

    // The mode a browser needs, where receiving cannot be paused.
    [Fact]
    public async Task ReadingAheadHoldsNoMoreThanItsLimit()
    {
        (WebSocket near, WebSocket far, _, _) = Pair();
        await using var stream = new WebSocketTransport(near, readAhead: true, limit: 100_000);
        Task flood = Task.Run(async () =>
        {
            try
            {
                for (int i = 0; i < 100; i++)
                {
                    await far.SendAsync(new byte[10_000], WebSocketMessageType.Binary, true, default);
                }
            }
            catch (Exception e) when (e is WebSocketException or IOException or InvalidOperationException)
            {
            }
        });

        // Nothing is read until the limit has been passed.
        await Task.Delay(TimeSpan.FromMilliseconds(500));
        var buffer = new byte[64 * 1024];
        long total = 0;
        IOException failure = await Assert.ThrowsAsync<IOException>(async () =>
        {
            for (int count; (count = await stream.ReadAsync(buffer).AsTask().WaitAsync(Wait)) > 0; total += count)
            {
            }
        });
        Assert.InRange(total, 0, 100_000);
        Assert.Contains("100000 bytes", failure.Message, StringComparison.Ordinal);
        await flood.WaitAsync(Wait);
    }

    [Fact]
    public async Task ASessionRunsOverAWebSocketWithLargeTransfersEachWay()
    {
        (WebSocket near, WebSocket far, _, _) = Pair();
        using var server = new Server();
        Task serving = SshServer.ServeAsync(SshWebSocket.ToStream(far), server.Settings);
        await using (SshConnection connection = await SshConnection.ConnectAsync(SshWebSocket.ToStream(near), server.Client).WaitAsync(Wait))
        {
            await EchoAsync(connection, 8 * 1024 * 1024);
        }

        await serving.WaitAsync(Wait);
    }

    [Fact]
    public async Task ASocketDroppedMidTransferIsALostConnection()
    {
        (WebSocket near, WebSocket far, _, Stream farTransport) = Pair();
        using var server = new Server();
        Task serving = SshServer.ServeAsync(SshWebSocket.ToStream(far), server.Settings);
        await using SshConnection connection = await SshConnection.ConnectAsync(SshWebSocket.ToStream(near), server.Client).WaitAsync(Wait);
        await using SshSession session = await connection.ExecuteAsync("echo").WaitAsync(Wait);
        await session.StandardInput.WriteAsync(new byte[1000]);
        await session.StandardOutput.ReadExactlyAsync(new byte[1000]).AsTask().WaitAsync(Wait);
        await farTransport.DisposeAsync();

        SshDisconnectedException lost = await Assert.ThrowsAsync<SshDisconnectedException>(
            () => session.StandardOutput.ReadAsync(new byte[10]).AsTask().WaitAsync(Wait));
        Assert.Equal(SshDisconnectReason.ConnectionLost, lost.Reason);
        await serving.ContinueWith(static t => _ = t.Exception, TaskScheduler.Default).WaitAsync(Wait);
    }

    [Fact]
    public async Task TheTransportOpensARealWebSocket()
    {
        using var server = new Server();
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        await using WebApplication app = builder.Build();
        app.UseWebSockets();
        app.Map("/ssh", async (HttpContext context) =>
        {
            using WebSocket socket = await context.WebSockets.AcceptWebSocketAsync();
            await SshServer.ServeAsync(SshWebSocket.ToStream(socket), server.Settings);
        });
        await app.StartAsync();
        var address = new Uri("ws" + app.Urls.First()["http".Length..]);

        SshClientSettings settings = server.Client with { OpenTransport = SshWebSocket.Transport(new Uri(address, "ssh")) };
        await using (SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Wait))
        {
            await EchoAsync(connection, 1024 * 1024);
        }

        IOException refused = await Assert.ThrowsAsync<IOException>(
            () => SshWebSocket.Transport(new Uri(address, "nothing-here?token=secret"))(default).AsTask().WaitAsync(Wait));
        Assert.DoesNotContain("secret", refused.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => SshWebSocket.Transport(new Uri("https://example.test/")));
        await app.StopAsync(CancellationToken.None);
    }

    private static async Task EchoAsync(SshConnection connection, int length)
    {
        await using SshSession session = await connection.ExecuteAsync("echo").WaitAsync(Wait);
        byte[] sent = RandomNumberGenerator.GetBytes(length);
        var received = new MemoryStream();
        Task reading = session.StandardOutput.CopyToAsync(received);
        await session.StandardInput.WriteAsync(sent).AsTask().WaitAsync(Wait);
        await session.StandardInput.DisposeAsync();
        await reading.WaitAsync(Wait);
        Assert.Equal(0, (await session.WaitForExitAsync().WaitAsync(Wait)).Status);
        Assert.Equal(sent, received.ToArray());
    }

    // Two WebSockets joined by in-memory pipes, and the stream under each: disposing one drops the line.
    private static (WebSocket Near, WebSocket Far, Stream NearTransport, Stream FarTransport) Pair()
    {
        var up = new System.IO.Pipelines.Pipe();
        var down = new System.IO.Pipelines.Pipe();
        var near = new Line(down.Reader.AsStream(), up.Writer.AsStream());
        var far = new Line(up.Reader.AsStream(), down.Writer.AsStream());
        return (WebSocket.CreateFromStream(near, new WebSocketCreationOptions { IsServer = false }),
            WebSocket.CreateFromStream(far, new WebSocketCreationOptions { IsServer = true }), near, far);
    }

    private sealed class Server : IDisposable
    {
        private readonly ISigningKey _key = PrivateKey.FromEd25519(RecursiveAI.OneCrypto.Primitives.Ed25519PrivateKey.Generate(), ownsKey: true);

        public Server()
        {
            var host = new SshHostKey(_key);
            Settings = new SshServerSettings
            {
                HostKeys = [host],
                Authenticator = new Anyone(),
                Policy = new SshSessionPolicy { AllowExec = true },
                Exec = async (session, cancellationToken) =>
                {
                    await session.StandardInput.CopyToAsync(session.StandardOutput, cancellationToken);
                    return 0;
                },
            };
            Client = new SshClientSettings
            {
                Host = "test",
                UserName = "test",
                HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            };
        }

        public SshServerSettings Settings { get; }

        public SshClientSettings Client { get; }

        public void Dispose() => _key.Dispose();
    }

    private sealed class Anyone : ISshAuthenticator
    {
        public System.Collections.Immutable.ImmutableArray<string> Methods => ["password"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName)));
    }

    // Dropping the line ends both directions, as a lost TCP connection does.
    private sealed class Line(Stream input, Stream output) : Stream
    {
        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            input.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            output.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => output.FlushAsync(cancellationToken);

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                output.Dispose();
                input.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
