using System.Buffers.Binary;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Protocol;

namespace OneSsh.Tests;

/// <summary>A key exchange costs far more work than the bytes that ask for it, so the ones a peer starts are limited: freely
/// after enough traffic, and otherwise from a budget that refills with time.</summary>
public class RekeyCostTests
{
    private const string FiniteField = "diffie-hellman-group14-sha256";
    private const string Curve = "curve25519-sha256";
    private const byte Ignore = 2;
    private const byte ChannelData = 94;

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 0)]
    [InlineData(true, 64 * 1024)]
    [InlineData(false, 64 * 1024)]
    public void APeerThatKeepsAskingForFiniteFieldExchangesIsCut(bool hostileServer, int padding)
    {
        (TestPeer hostile, TestPeer victim) = Connected(FiniteField, hostileServer);

        int granted = Rekey(hostile, victim, times: 20, () => Send(hostile, victim, Ignore, padding));

        Assert.Equal(16, granted);
        Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(victim.Error).Reason);
        Assert.Contains("RekeyLimit", victim.Error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ExchangesByVolumeGoOn(bool peerIsServer)
    {
        (TestPeer peer, TestPeer other) = Connected(FiniteField, peerIsServer);

        // A megabyte from the peer before each exchange.
        int granted = Rekey(peer, other, times: 20, () => Send(peer, other, Ignore, 1 << 20));

        Assert.Equal(20, granted);
        Assert.Null(other.Error);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ExchangesByVolumeGoOnWhenWeAreTheSender(bool peerIsServer)
    {
        (TestPeer peer, TestPeer sender) = Connected(FiniteField, peerIsServer);

        int granted = Rekey(peer, sender, times: 20, () =>
        {
            for (int i = 0; i < 16 * 32; i++)
            {
                Send(sender, peer, ChannelData, 32 * 1024);
            }
        });

        Assert.Equal(20, granted);
        Assert.Null(sender.Error);
    }

    // A peer whose RekeyLimit is 16K asks again after about that much from us, far more often than the budget refills.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void CheapExchangesByASmallVolumeGoOnWhenWeAreTheSender(bool peerIsServer)
    {
        (TestPeer peer, TestPeer sender) = Connected(Curve, peerIsServer);

        int granted = Rekey(peer, sender, times: 700, () => Send(sender, peer, ChannelData, 12 << 10));

        Assert.Equal(700, granted);
        Assert.Null(sender.Error);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void CheapExchangesWithLittleSentBetweenThemAreCut(bool peerIsServer)
    {
        (TestPeer peer, TestPeer sender) = Connected(Curve, peerIsServer);

        int granted = Rekey(peer, sender, times: 700, () => Send(sender, peer, ChannelData, 2 << 10));

        Assert.Equal(512, granted);
    }

    [Fact]
    public void TimedExchangesGoOn()
    {
        (TestPeer server, TestPeer client) = Connected(FiniteField, hostileServer: true);
        int round = 0;

        int granted = Rekey(server, client, times: 40, () => client.Advance(TimeSpan.FromSeconds(10 * ++round)));

        Assert.Equal(40, granted);
        Assert.Null(client.Error);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void CheapExchangesAtATinyIntervalGoOn(bool peerIsServer)
    {
        (TestPeer peer, TestPeer other) = Connected(Curve, peerIsServer);
        int round = 0;

        // One a second with nothing between, three times as often as the budget refills, then a burst.
        int granted = Rekey(peer, other, times: 300, () => other.Advance(TimeSpan.FromSeconds(++round)));
        granted += Rekey(peer, other, times: 100, () => { });

        Assert.Equal(400, granted);
        Assert.Null(other.Error);
    }

    [Fact]
    public void APeerThatKeepsAskingForCheapExchangesIsCut()
    {
        (TestPeer server, TestPeer client) = Connected(Curve, hostileServer: true);

        int granted = Rekey(server, client, times: 600, () => { });

        Assert.Equal(512, granted);
        Assert.Equal(SshDisconnectReason.KeyExchangeFailed, Assert.IsType<SshProtocolException>(client.Error).Reason);
    }

    // The peer that will start the exchanges comes first. Keys by volume and by time are off, so it starts every one.
    private static (TestPeer Peer, TestPeer Other) Connected(string kex, bool hostileServer)
    {
        var limits = new SshLimits { RekeyInterval = TimeSpan.Zero };
        SshAlgorithmPreferences Set(SshRole role) => SshAlgorithms.Default(role) with { KeyExchange = [kex] };
        TestPeer client = TestPeer.Client(o => o with { Algorithms = Set(SshRole.Client), Limits = limits });
        TestPeer server = TestPeer.Server(o => o with { Algorithms = Set(SshRole.Server), Limits = limits });
        Wire.Connect(client, server);
        client.Authenticate();
        server.Authenticate();
        return hostileServer ? (server, client) : (client, server);
    }

    // How many exchanges the other side went through with.
    private static int Rekey(TestPeer peer, TestPeer other, int times, Action before)
    {
        int first = other.Exchanges;
        for (int i = 0; i < times && other.Error is null; i++)
        {
            before();
            peer.Transport.RequestKeyExchange();
            Wire.Pump(peer, other);
        }

        return other.Exchanges - first;
    }

    private static void Send(TestPeer from, TestPeer to, byte number, int length)
    {
        if (length == 0)
        {
            return;
        }

        // A string field filling the message, which is all an SSH_MSG_IGNORE holds.
        byte[] payload = new byte[5 + Math.Min(length, 32 * 1024)];
        payload[0] = number;
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(1), payload.Length - 5);
        for (int sent = 0; sent < length; sent += payload.Length - 5)
        {
            from.SendPayload(payload);
        }

        Wire.Pump(from, to);
    }
}
