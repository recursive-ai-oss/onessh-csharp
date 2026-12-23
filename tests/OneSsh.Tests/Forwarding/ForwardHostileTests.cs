using System.Net;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A scripted server that opens what it was not asked for, answers late or not at all.</summary>
public class ForwardHostileTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task OnlyChannelsForForwardsAskedForAreAccepted()
    {
        (SshConnection connection, FakeEngine engine) = await ConnectAsync();
        await using SshConnection owned = connection;

        Open(engine, 100, new ForwardedTcpipOpenData("127.0.0.1", 80, "192.0.2.1", 1));
        Open(engine, 101, new ForwardedStreamLocalOpenData("/run/x.sock", string.Empty));
        Open(engine, 102, new X11OpenData("192.0.2.1", 1));
        Open(engine, 103, new AuthAgentOpenData());
        Open(engine, 104, new DirectTcpipOpenData("127.0.0.1", 22, "192.0.2.1", 1));
        await UntilAsync(() => engine.Rejected.Count == 5);

        // A forward the server refused, and one it never answered, admit nothing afterwards.
        Task<SshForward> refused = connection.ForwardRemoteAsync("localhost", 8000, "127.0.0.1", 9);
        await UntilAsync(() => engine.Globals.Count == 1);
        Reply(engine, success: false);
        await Assert.ThrowsAsync<SshRequestRefusedException>(() => refused.WaitAsync(Patience));
        Open(engine, 105, new ForwardedTcpipOpenData("localhost", 8000, "192.0.2.1", 1));
        await UntilAsync(() => engine.Rejected.Count == 6);
    }

    [Fact]
    public async Task ARequestNeverAnsweredDoesNotHangAndALateGrantIsTakenBack()
    {
        (SshConnection connection, FakeEngine engine) = await ConnectAsync();
        await using SshConnection owned = connection;
        using var stop = new CancellationTokenSource();
        Task<SshForward> asking = connection.ForwardRemoteAsync("localhost", 8000, "127.0.0.1", 9, stop.Token);
        await UntilAsync(() => engine.Globals.Count == 1);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => asking.WaitAsync(Patience));

        Open(engine, 100, new ForwardedTcpipOpenData("localhost", 8000, "192.0.2.1", 1));
        await UntilAsync(() => engine.Rejected.Count == 1);
        Reply(engine, success: true);
        await UntilAsync(() => engine.Globals.Count == 2);
        Assert.Equal(new CancelTcpipForwardRequest("localhost", 8000), engine.Globals.Last());
    }

    [Fact]
    public async Task RepliesBelongToRequestsInOrder()
    {
        (SshConnection connection, FakeEngine engine) = await ConnectAsync();
        await using SshConnection owned = connection;
        Task<SshForward> first = connection.ForwardRemoteAsync("localhost", 0, "127.0.0.1", 9);
        await UntilAsync(() => engine.Globals.Count == 1);
        Task<SshForward> second = connection.ForwardRemoteAsync("localhost", 0, "127.0.0.1", 10);
        await UntilAsync(() => engine.Globals.Count == 2);
        Reply(engine, success: true, port: 4001);
        Reply(engine, success: false);
        SshForward forward = await first.WaitAsync(Patience);
        Assert.Equal((4001, new DnsEndPoint("localhost", 4001)), (forward.BoundPort, forward.BoundEndPoint));
        await Assert.ThrowsAsync<SshRequestRefusedException>(() => second.WaitAsync(Patience));
    }

    private static async Task<(SshConnection, FakeEngine)> ConnectAsync()
    {
        var engine = new FakeEngine();
        var settings = new SshClientSettings
        {
            Host = "example.test",
            UserName = "u",
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            ConnectTimeout = TimeSpan.FromSeconds(2),
        };
        SshConnection connection = await SshConnection.ConnectAsync(engine, new LoopbackStream(), settings, default).WaitAsync(Patience);
        engine.Driver = connection.Driver;
        return (connection, engine);
    }

    // Events are raised from here and read by the pump; a byte through the loopback wakes it.
    private static void Open(FakeEngine engine, uint channel, ChannelOpenData data) => engine.Post(new ChannelOpenRequested(channel, data));

    private static void Reply(FakeEngine engine, bool success, int port = 0)
    {
        byte[] data = port == 0 ? [] : [0, 0, (byte)(port >> 8), (byte)port];
        engine.Post(new GlobalReplyReceived(success, data));
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(Patience);
        while (!condition())
        {
            await Task.Delay(10, deadline.Token);
        }
    }
}
