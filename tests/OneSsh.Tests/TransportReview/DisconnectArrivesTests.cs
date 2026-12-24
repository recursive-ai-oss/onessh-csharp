using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;
using OneSsh.Tests.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A disconnect message arrives although its sender still had bytes to read when it closed. The peer here takes little
/// at a time and reads late, so that what was sent to it is still on its way when the socket is closed.</summary>
public class DisconnectArrivesTests
{
    // An identification line, then bytes that are no packet, more than either side reads in one go.
    // Sent as a peer of ours, which is sent the algorithm lists without waiting for its own.
    private const int Banner = 21;
    private static readonly byte[] Junk = [.. "SSH-2.0-OneSsh_test\r\n"u8, .. Enumerable.Repeat((byte)0xff, 200_000)];

    private static Socket LittleAtATime() =>
        new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveBufferSize = 1 };

    // Sends the junk, waits until the other side is done, then reads to the end.
    private static async Task<byte[]> ProvokeAndReadLateAsync(Socket socket, Task done, CancellationToken token)
    {
        await socket.SendAsync(Junk.AsMemory(0, Banner), token);

        // By now the other side has answered with its algorithm lists, which are more than is taken here at once.
        await Task.Delay(TimeSpan.FromMilliseconds(500), token);
        Task sending = socket.SendAsync(Junk.AsMemory(Banner), token).AsTask();
        await done.WaitAsync(token);

        // Past the time the other side reads before it closes.
        await Task.Delay(TimeSpan.FromSeconds(2), token);
        var received = new MemoryStream();
        byte[] buffer = new byte[4096];
        int count;
        while ((count = await socket.ReceiveAsync(buffer, token)) > 0)
        {
            received.Write(buffer, 0, count);
        }

        await sending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        return received.ToArray();
    }

    // RFC 4253 §6: the number of the last packet sent in the clear.
    private static byte LastMessage(byte[] received)
    {
        int at = received.AsSpan().IndexOf((byte)'\n') + 1;
        byte last = 0;
        while (at < received.Length)
        {
            last = received[at + 5];
            at += 4 + BinaryPrimitives.ReadInt32BigEndian(received.AsSpan(at));
        }

        Assert.Equal(received.Length, at);
        return last;
    }

    private static SshServerSettings Settings(ISigningKey key, Recorder audit) => new()
    {
        HostKeys = [new SshHostKey(key)],
        Authenticator = SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(null)),
        Audit = audit,

        // Names enough that the first message alone is more than the peer takes at once.
        Algorithms = SshAlgorithms.Legacy(SshRole.Server),
    };

    [Fact]
    public async Task TheReasonAServerGivesArrives()
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        using ISigningKey key = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        var audit = new Recorder();
        await using SshServerListener listener =
            await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), Settings(key, audit), deadline.Token);
        using Socket socket = LittleAtATime();
        await socket.ConnectAsync(listener.LocalEndPoint, deadline.Token);

        async Task Refused()
        {
            while (!audit.Events.OfType<SshRefusalAudit>().Any())
            {
                await Task.Delay(20, deadline.Token);
            }
        }

        Assert.Equal(1, LastMessage(await ProvokeAndReadLateAsync(socket, Refused(), deadline.Token)));
    }

    [Fact]
    public async Task TheReasonAClientGivesArrivesThoughTheServerNeverCloses()
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        using ISigningKey key = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        using Socket listener = LittleAtATime();
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen();
        Task<SshConnection> connecting = SshConnection.ConnectAsync(
            new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = ((IPEndPoint)listener.LocalEndPoint!).Port,
                UserName = "alice",
                HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(key.PublicKey)),
            },
            deadline.Token);
        using Socket socket = await listener.AcceptAsync(deadline.Token);

        Assert.Equal(1, LastMessage(await ProvokeAndReadLateAsync(socket, connecting.ContinueWith(_ => { }, deadline.Token), deadline.Token)));
        await Assert.ThrowsAnyAsync<SshException>(() => connecting);
    }

    [Fact]
    public async Task AConnectionBeingReadOutHoldsNoPlaceBeforeLogin()
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        using ISigningKey key = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        SshServerSettings settings = Settings(key, new Recorder()) with
        {
            ServerLimits = new SshServerLimits { MaxStartupsBegin = 1, MaxStartupsFull = 1, MaxStartupsPerSource = 1 },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, deadline.Token);
        using var first = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await first.ConnectAsync(listener.LocalEndPoint, deadline.Token);
        await first.SendAsync(Junk.AsMemory(0, 1000), deadline.Token);
        byte[] buffer = new byte[4096];
        while (await first.ReceiveAsync(buffer, deadline.Token) > 0)
        {
        }

        // The server has ended its side and, for a while, waits for ours.
        using var second = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await second.ConnectAsync(listener.LocalEndPoint, deadline.Token);
        int count = await second.ReceiveAsync(buffer, deadline.Token);
        Assert.StartsWith("SSH-2.0-", Encoding.ASCII.GetString(buffer, 0, count), StringComparison.Ordinal);
    }
}
