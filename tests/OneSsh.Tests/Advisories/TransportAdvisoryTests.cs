using System.Buffers.Binary;
using OneSsh.Tests;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests.Advisories;

/// <summary>Weaknesses of the transport layer that SSH implementations have had, from their advisories and papers.</summary>
public sealed class TransportAdvisoryTests
{
    public static TheoryData<bool, string> Injected()
    {
        var data = new TheoryData<bool, string>();
        foreach (bool onServer in new[] { true, false })
        {
            foreach (string message in new[] { "ignore", "debug", "unimplemented", "ext-info", "channel-open", "userauth-success" })
            {
                data.Add(onServer, message);
            }
        }

        return data;
    }

    /// <summary>Terrapin (CVE-2023-48795) and the rogue extension and session attacks built on it (CVE-2023-46445, -46446):
    /// whatever someone on the path puts into the first key exchange ends the connection.</summary>
    [Theory]
    [MemberData(nameof(Injected))]
    public void NothingCanBeSlippedIntoTheFirstKeyExchange(bool onServer, string message)
    {
        using var attack = Attack.Unstarted(onServer ? SshRole.Server : SshRole.Client);
        byte[] payload = message switch
        {
            "ignore" => new IgnoreMessage(Array.Empty<byte>()).ToPayload(),
            "debug" => new DebugMessage(false, "x", "").ToPayload(),
            "unimplemented" => new UnimplementedMessage(0).ToPayload(),
            "ext-info" => new ExtInfoMessage([new SshExtension("server-sig-algs", "ssh-rsa"u8.ToArray())]).ToPayload(),
            "channel-open" => new ChannelOpenMessage(0, 1000, 1000, new SessionOpenData()).ToPayload(),
            _ => new UserAuthSuccessMessage().ToPayload(),
        };

        // So far the attacker has only its identification string to send.
        attack.Receive([.. attack.Attacker.TakeOutput(), .. Attack.ClearPacket(payload)]);
        if (!attack.Closed)
        {
            // Before the peer's KEXINIT strict key exchange is not yet known, and the KEXINIT that follows is then refused.
            attack.Pump();
        }

        attack.AssertProtocolError();
        Assert.DoesNotContain(attack.Events, e => e is ChannelOpenRequested or Protocol.Authenticated);
    }

    public static TheoryData<bool, uint, byte> BadPackets() => new()
    {
        { true, uint.MaxValue, 4 },
        { false, uint.MaxValue, 4 },
        { true, 0x7FFFFFFF, 4 },
        { false, 0x00100000, 4 },
        { true, 0, 0 },
        { true, 4, 0 },
        { true, 12, 12 },
        { false, 12, 255 },
        { true, 12, 3 },
        { false, 13, 4 },
    };

    /// <summary>Lengths and padding that once made other libraries write past a buffer or allocate at a stranger's word
    /// (CVE-2019-3855, CVE-2026-55200 in libssh2): refused, from a client or a server, before anything is read for them.</summary>
    [Theory]
    [MemberData(nameof(BadPackets))]
    public void AForgedPacketLengthOrPaddingIsRefused(bool onServer, uint length, byte padding)
    {
        using var attack = Attack.Unstarted(onServer ? SshRole.Server : SshRole.Client);
        byte[] packet = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(packet, length);
        packet[4] = padding;

        attack.Receive([.. "SSH-2.0-attacker\r\n"u8, .. packet]);

        attack.AssertProtocolError();
    }

    /// <summary>A count in an extension or name list is not a promise of that much data (CVE-2026-55199 in libssh2, and the
    /// oversized KEXINIT lists of several others).</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AHugeCountEndsTheConnectionAtOnce(bool inExtensions)
    {
        using var attack = Attack.OnClient();
        byte[] payload = inExtensions
            ? [7, 0xff, 0xff, 0xff, 0xff]
            : [20, .. new byte[16], 0xff, 0xff, 0xff, 0xff];

        attack.SendPayload(payload);

        attack.AssertProtocolError();
    }

    /// <summary>CVE-2025-26466: pings before authentication cost a server nothing it keeps.</summary>
    [Fact]
    public void PingsBeforeAuthenticationAreNotAnswered()
    {
        using var attack = Attack.OnServer();
        byte[] ping = new PingMessage(new byte[8000]).ToPayload();
        for (int i = 0; i < 200; i++)
        {
            attack.Attacker.SendPayload(ping);
            byte[] bytes = attack.Attacker.TakeOutput();
            attack.Receive(bytes);
            Assert.Equal(0, attack.Engine.Output.Length);
        }

        Assert.False(attack.Closed);
    }

    /// <summary>Key exchanges cost a server a signature each, so a client that has not logged in gets few of them.</summary>
    [Fact]
    public void KeyExchangesBeforeAuthenticationRunOut()
    {
        using var attack = Attack.OnServer();
        int asked = 0;
        for (; asked < 100 && !attack.Closed; asked++)
        {
            attack.Attacker.Transport.RequestKeyExchange();
            attack.Pump();
        }

        attack.AssertProtocolError();
        Assert.InRange(asked, 1, 10);
    }

    /// <summary>A peer that provokes replies and reads none (held output, as in CVE-2025-22869) is cut off.</summary>
    [Fact]
    public void RepliesNobodyReadsAreBounded()
    {
        using var attack = Attack.OnServer();
        int sent = 0;
        for (; sent < 100_000 && !attack.Closed; sent++)
        {
            attack.Attacker.SendPayload([200]);
            attack.Receive(attack.Attacker.TakeOutput());
        }

        Assert.True(attack.Closed);
        Assert.InRange(attack.Engine.Output.Length, 0, 300 * 1024);
    }

    /// <summary>CVE-2024-6387 is a race in a signal handler that ran when the login grace time ended. Here the grace time is a
    /// deadline the engine is told about: it ends the connection from the same single thread of control as everything else.</summary>
    [Theory]
    [InlineData(119, false)]
    [InlineData(121, true)]
    public void TheGraceTimeIsADeadlineNotAnInterrupt(int seconds, bool closed)
    {
        using var attack = Attack.OnServer();

        attack.Engine.Advance(TimeSpan.FromSeconds(seconds));

        Assert.Equal(closed, attack.Closed);
    }

    /// <summary>Compression bombs: the only compression a server offers by default starts after login (draft-miller-secsh-compression-delayed).</summary>
    [Fact]
    public void ADefaultServerOffersNoCompressionBeforeLogin() =>
        Assert.Equal(["none", "zlib@openssh.com"], TestPeer.Algorithms(SshRole.Server).Compression);

    /// <summary>Nothing is told to a server, not even that a login is wanted, before its host key was accepted (the failure
    /// behind CVE-2025-26465 and CVE-2024-45337 style verification skips).</summary>
    [Fact]
    public void AClientSendsNothingPastTheHandshakeWithoutAnAcceptedHostKey()
    {
        using var attack = Attack.Unstarted(SshRole.Client, acceptHostKey: false);

        attack.Pump();
        attack.Send(new UserAuthSuccessMessage());

        Assert.Single(attack.Events.OfType<HostKeyVerificationRequired>());
        Assert.Empty(attack.Answers);
        Assert.DoesNotContain(attack.Events, e => e is Protocol.Authenticated or PasswordRequired);
    }
}
