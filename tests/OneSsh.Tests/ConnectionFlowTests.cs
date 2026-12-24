using System.Runtime.CompilerServices;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

public sealed class ConnectionFlowTests
{
    private static readonly SshSessionPolicy Sessions = new() { AllowShell = true, MaxSessions = 1000 };

    private static readonly SshLimits Small = new() { ChannelWindowSize = 1000, ChannelMaxPacketSize = 400, MaxChannels = 8 };

    private static ConnectionTestHost Server(SshLimits? limits = null) => new(SshRole.Server, Sessions, limits ?? Small);

    [Fact]
    public void SendingStopsAtTheWindowAndOtherChannelsGoOn()
    {
        ConnectionTestHost server = Server(SshLimits.Default);
        uint blocked = server.PeerOpens(new SessionOpenData(), window: 10, maxPacket: 4, sender: 1);
        uint other = server.PeerOpens(new SessionOpenData(), window: 100, maxPacket: 100, sender: 2);
        Assert.Equal(10, server.Layer.SendData(blocked, new byte[25], null));
        Assert.Equal([4, 4, 2], server.TakeSent().Select(p => ChannelDataMessage.Read(p).Data.Length));
        Assert.Equal(0, server.Layer.SendData(blocked, new byte[1], 1));
        Assert.Equal(50, server.Layer.SendData(other, new byte[50], 1));
        Assert.Equal(2u, ChannelExtendedDataMessage.Read(Assert.Single(server.TakeSent())).RecipientChannel);
        Assert.Empty(server.Events);

        server.Receive(new ChannelWindowAdjustMessage(blocked, 15));
        Assert.Equal(blocked, server.Next<ChannelWindowAvailable>().Channel);
        Assert.Equal(15, server.Layer.SendData(blocked, new byte[15], null));
    }

    [Fact]
    public void AWindowAdjustPastTheMaximumIsAViolation()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData(), window: 10);
        server.Receive(new ChannelWindowAdjustMessage(s, uint.MaxValue - 10));
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelWindowAdjustMessage(s, 1)));
    }

    [Fact]
    public void SendingStopsAtTheOutputLimit()
    {
        ConnectionTestHost server = Server(SshLimits.Default);
        uint s = server.PeerOpens(new SessionOpenData());
        server.PendingOutputBytes = server.Limits.MaxBufferedBytes - 109;
        Assert.Equal(100, server.Layer.SendData(s, new byte[500], null));
        server.PendingOutputBytes = server.Limits.MaxBufferedBytes;
        Assert.Equal(0, server.Layer.SendData(s, new byte[500], null));
    }

    // Above what the transport queues, a very large limit makes data wait rather than end in the transport's error.
    [Fact]
    public void SendingStopsWellUnderWhatTheTransportQueues()
    {
        ConnectionTestHost server = Server(SshLimits.Default with { MaxBufferedBytes = int.MaxValue });
        uint s = server.PeerOpens(new SessionOpenData());
        server.PendingOutputBytes = 1 << 29;
        Assert.Equal(0, server.Layer.SendData(s, new byte[500], null));
    }

    [Fact]
    public void DataBeyondTheWindowIsAViolation()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.PeerData(s, 400);
        server.PeerData(s, 400);
        server.PeerData(s, 200);
        Assert.Throws<SshProtocolException>(() => server.PeerData(s, 1));
    }

    [Fact]
    public void DataBeyondTheMaximumPacketIsAViolation()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        Assert.Throws<SshProtocolException>(() => server.PeerData(s, 401));
    }

    [Fact]
    public void EmptyDataIsIgnored()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.PeerData(s, 0);
        server.Layer.Receive(ConnectionTestHost.DataPayload(s, 0, 1));
        Assert.Empty(server.Events);
        Assert.Null(server.Error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void DataAfterEndOfFileIsAViolation(int length)
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.Receive(new ChannelEofMessage(s));
        Assert.Throws<SshProtocolException>(() => server.PeerData(s, length));
        Assert.Throws<SshProtocolException>(() => server.Receive(new ChannelEofMessage(s)));
    }

    [Fact]
    public void DataAfterCloseIsAViolation()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.Receive(new ChannelCloseMessage(s));
        Assert.Throws<SshProtocolException>(() => server.PeerData(s, 1));
    }

    [Fact]
    public void WeSendNoDataAfterOurEndOfFile()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.Layer.SendEof(s);
        server.Layer.SendEof(s);
        Assert.Equal([SshMessageNumber.ChannelEof], server.TakeNumbers());
        Assert.Throws<InvalidOperationException>(() => server.Layer.SendData(s, new byte[1], null));
    }

    [Fact]
    public void TheCallerDecidesWhenEachByteIsCredited()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.PeerData(s, 300);
        server.Layer.Receive(ConnectionTestHost.DataPayload(s, 400, 1));
        server.PeerData(s, 300);
        Assert.Empty(server.Sent);

        // Standard error is credited on arrival while standard output stays unread. The window is empty, so the adjust goes out.
        server.Layer.ConsumeData(s, 400);
        Assert.Equal(400u, ChannelWindowAdjustMessage.Read(Assert.Single(server.TakeSent())).BytesToAdd);

        // With room left for a packet, small credits are batched.
        server.Layer.ConsumeData(s, 200);
        Assert.Empty(server.Sent);
        Assert.Throws<InvalidOperationException>(() => server.Layer.ConsumeData(s, 401));
        server.Layer.ConsumeData(s, 400);
        Assert.Equal(600u, ChannelWindowAdjustMessage.Read(Assert.Single(server.TakeSent())).BytesToAdd);
    }

    [Fact]
    public void UnknownExtendedDataIsCreditedBack()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        for (int i = 0; i < 100; i++)
        {
            server.Layer.Receive(ConnectionTestHost.DataPayload(s, 400, 2));
        }

        Assert.Empty(server.Events);
        Assert.NotEmpty(server.Sent);
    }

    [Fact]
    public void AnEventHandedBackCarriesTheNextData()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.PeerData(s, 100);
        server.PeerData(s, 100);
        var first = server.Next<ChannelDataReceived>();
        var second = server.Next<ChannelDataReceived>();
        Assert.NotSame(first, second);
        server.Layer.Recycle(first);
        server.PeerData(s, 100);
        Assert.Same(first, server.Next<ChannelDataReceived>());
    }

    [Fact]
    public void UnreadBytesKeepNoEventAlive()
    {
        ConnectionTestHost server = Server(SshLimits.Default);
        uint s = server.PeerOpens(new SessionOpenData());
        server.CountOnly = true;
        WeakReference handedOver = OneByte(server, s);
        GC.Collect();
        Assert.False(handedOver.IsAlive);
        Assert.InRange(server.Layer.ChargedBytes, 1, server.Limits.MaxBufferedBytes);

        [MethodImpl(MethodImplOptions.NoInlining)]
        static WeakReference OneByte(ConnectionTestHost server, uint channel)
        {
            server.PeerData(channel, 1);
            return new WeakReference(server.Next<ChannelDataReceived>());
        }
    }

    [Fact]
    public void SteadyTransferAllocatesNothingPerPacket()
    {
        ConnectionTestHost server = Server(SshLimits.Default);
        uint s = server.PeerOpens(new SessionOpenData());
        byte[] payload = ConnectionTestHost.DataPayload(s, 32768);
        var buffer = new byte[32768];
        server.Receive(new ChannelWindowAdjustMessage(s, 1 << 30));
        server.CountOnly = true;

        void Round()
        {
            server.Layer.Receive(payload);
            var received = (ChannelDataReceived)server.Events.Dequeue();
            server.Layer.ConsumeData(s, 32768);
            server.Layer.Recycle(received);
            server.Layer.SendData(s, buffer, null);
        }

        for (int i = 0; i < 1000; i++)
        {
            Round();
        }

        // The best of several batches: something other than the packets now and then allocates a little on this thread. An
        // allocation for each packet shows in every batch.
        long least = long.MaxValue;
        for (int batch = 0; batch < 5 && least > 0; batch++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 1000; i++)
            {
                Round();
            }

            least = Math.Min(least, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        Assert.Equal(0, least);
    }

    [Fact]
    public void MemoryStaysBoundedUnderAPeerThatOpensFloodsAndAbandons()
    {
        var limits = new SshLimits { MaxChannels = 16, MaxBufferedBytes = 1024 * 1024 };
        ConnectionTestHost server = Server(limits);
        long bound = limits.MaxBufferedBytes + ((long)limits.MaxChannels * limits.ChannelMaxPacketSize);

        // Fills every window it is given, as far as the channel limit, never closing; the application reads nothing.
        for (uint peer = 0; peer < 40; peer++)
        {
            server.Receive(new ChannelOpenMessage(peer, 1000, 1000, new SessionOpenData()));
            if (server.Events.Dequeue() is not ChannelOpenRequested open)
            {
                continue;
            }

            server.Layer.AcceptChannel(open.Channel);
            ChannelOpenConfirmationMessage confirmation = ChannelOpenConfirmationMessage.Read(server.Sent[^1]);
            for (long left = confirmation.InitialWindowSize; left > 0; left -= limits.ChannelMaxPacketSize)
            {
                server.PeerData(open.Channel, (int)Math.Min(left, limits.ChannelMaxPacketSize));
                server.Events.Dequeue();
            }
        }

        Assert.Equal(16, server.Layer.ChannelCount);
        Assert.InRange(server.Layer.ChargedBytes, 1, bound);

        // Channels the peer closes keep their places while their bytes are unread.
        for (uint id = 0; id < 16; id++)
        {
            server.Receive(new ChannelCloseMessage(id));
        }

        server.Events.Clear();
        server.Sent.Clear();
        server.Receive(new ChannelOpenMessage(99, 1000, 1000, new SessionOpenData()));
        Assert.Equal(SshChannelOpenFailureReason.ResourceShortage, ChannelOpenFailureMessage.Read(Assert.Single(server.Sent)).Reason);
        for (uint id = 0; id < 16; id++)
        {
            server.Layer.CloseChannel(id);
        }

        Assert.Equal(0, server.Layer.ChargedBytes);
        server.Events.Clear();

        // Then opens, floods and closes over and over, with an application that drops what it did not read.
        for (uint peer = 0; peer < 2000; peer++)
        {
            server.Sent.Clear();
            server.Data.Clear();
            server.Receive(new ChannelOpenMessage(peer, 1000, 1000, new SessionOpenData()));
            uint id = server.Next<ChannelOpenRequested>().Channel;
            server.Layer.AcceptChannel(id);
            server.PeerData(id, limits.ChannelMaxPacketSize);
            server.Receive(new ChannelCloseMessage(id));
            server.Layer.CloseChannel(id);
            server.Events.Clear();
            Assert.InRange(server.Layer.ChargedBytes, 0, bound);
        }

        Assert.Equal(0, server.Layer.ChannelCount);
        Assert.Null(server.Error);
    }

    [Fact]
    public void ClosingAChannelThePeerClosedReleasesItsUnreadBytes()
    {
        ConnectionTestHost server = Server();
        uint s = server.PeerOpens(new SessionOpenData());
        server.PeerData(s, 300);
        server.Receive(new ChannelCloseMessage(s));
        Assert.Equal(300, server.Layer.ChargedBytes);
        server.Layer.ConsumeData(s, 100);
        Assert.Equal(200, server.Layer.ChargedBytes);
        server.Layer.CloseChannel(s);
        Assert.Equal(0, server.Layer.ChargedBytes);
    }

    [Fact]
    public void ABusyChannelGrowsToTheFullWindow()
    {
        ConnectionTestHost server = Server(SshLimits.Default);
        server.Receive(new ChannelOpenMessage(0, 1000, 1000, new SessionOpenData()));
        uint s = server.Next<ChannelOpenRequested>().Channel;
        server.Layer.AcceptChannel(s);
        long window = ChannelOpenConfirmationMessage.Read(Assert.Single(server.TakeSent())).InitialWindowSize;
        Assert.Equal(256 * 1024, window);
        for (int i = 0; i < 400; i++)
        {
            server.PeerData(s, 32768);
            window -= 32768;
            server.Layer.ConsumeData(s, 32768);
            window += server.TakeSent().Sum(p => (long)ChannelWindowAdjustMessage.Read(p).BytesToAdd);
            server.Events.Clear();
            Assert.InRange(window, 1, server.Limits.ChannelWindowSize);
        }

        Assert.InRange(window, server.Limits.ChannelWindowSize / 2, server.Limits.ChannelWindowSize);
    }
}
