using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A forwarded connection whose channel the other side closes: what was sent before the close arrives, and the
/// connection ends normally.</summary>
public class ForwardCloseTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private sealed class Trusting : ISshHostKeyVerifier
    {
        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) =>
            new(new SshHostKeyDecision(SshHostKeyStatus.Trusted, "test"));
    }

    /// <summary>A relay between a channel of a scripted engine and one end of a Unix socket, whose buffers do not grow.</summary>
    private sealed class Rig : IAsyncDisposable
    {
        private readonly LoopbackStream _transport = new();
        private SshConnection _connection = null!;
        private uint _channel;

        public FakeEngine Engine { get; } = new();

        public Socket Target { get; private set; } = null!;

        public Task Relay { get; private set; } = null!;

        public FakeChannel Channel => Engine.Channels[_channel];

        public static async Task<Rig> StartAsync()
        {
            var rig = new Rig();
            var settings = new SshClientSettings { Host = "example.test", UserName = "u", HostKeyVerifier = new Trusting() };
            rig._connection = await SshConnection.ConnectAsync(rig.Engine, rig._transport, settings, default).WaitAsync(Patience);
            SshDriver driver = rig._connection.Driver;
            rig.Engine.Driver = driver;
            SshChannelStreams streams = await driver.InvokeCoreAsync(
                engine =>
                {
                    rig._channel = engine.OpenChannel(new DirectStreamLocalOpenData("/unused", "", 0));
                    return driver.OpenStreams(rig._channel);
                },
                default);

            DirectoryInfo directory = Directory.CreateTempSubdirectory("fc-");
            try
            {
                var address = new UnixDomainSocketEndPoint(Path.Combine(directory.FullName, "s"));
                using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                listener.Bind(address);
                listener.Listen();
                rig.Target = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await rig.Target.ConnectAsync(address);
                rig.Relay = ForwardRelay.RunAsync(await listener.AcceptAsync(), streams, () => { }, default);
            }
            finally
            {
                directory.Delete(recursive: true);
            }

            return rig;
        }

        /// <summary>Data from the peer and then its close, in the order they arrive.</summary>
        public void SendAndClose(byte[] data)
        {
            // The fake counts what is credited against what it sent itself.
            Channel.ReceiveWindow -= data.Length;
            foreach (byte[] packet in data.Chunk(FakeEngine.Packet))
            {
                Engine.Post(new ChannelDataReceived { Channel = _channel, Data = packet });
            }

            Engine.Post(new ChannelEofReceived(_channel));
            Engine.Post(new ChannelClosed(_channel));
        }

        /// <summary>Reads to the end of the stream, waiting after each of the first <paramref name="pauses"/> steps.</summary>
        public async Task<byte[]> ReadToEndAsync(int pauses, TimeSpan pause)
        {
            var received = new MemoryStream();
            byte[] buffer = new byte[64 * 1024];
            for (int since = 0, paused = 0; ;)
            {
                int count = await Target.ReceiveAsync(buffer).WaitAsync(Patience);
                if (count == 0)
                {
                    return received.ToArray();
                }

                received.Write(buffer, 0, count);
                if (paused < pauses && (since += count) >= buffer.Length)
                {
                    since = 0;
                    paused++;
                    await Task.Delay(pause);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            Target.Dispose();
            await _connection.DisposeAsync();
        }
    }

    // The engine takes the peer's close before the runtime has read the event for it, and the relay writes in between.
    [Fact]
    public async Task WhatCameBeforeACloseArrivesThoughAWriteMetTheCloseFirst()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix sockets as a socket pair.");
        await using Rig rig = await Rig.StartAsync();
        rig.Channel.Gone = true;
        await rig.Target.SendAsync("late"u8.ToArray());
        await rig.Channel.Refused.Task.WaitAsync(Patience);

        // Time for a relay that takes the refused write for a failure to cut the connection.
        await Task.Delay(300);
        Assert.False(rig.Relay.IsCompleted);
        rig.SendAndClose("tail"u8.ToArray());

        Assert.Equal("tail"u8.ToArray(), await rig.ReadToEndAsync(0, TimeSpan.Zero));
        await rig.Relay.WaitAsync(Patience);
    }

    // Takes longer in all than the relay waits for a socket that takes nothing.
    [Fact]
    public async Task ASlowReaderGetsAllThatAClosedChannelStillHeld()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix sockets as a socket pair.");
        await using Rig rig = await Rig.StartAsync();
        byte[] sent = new byte[FakeEngine.Window * 3];
        new Random(45).NextBytes(sent);
        rig.SendAndClose(sent);

        byte[] received = await rig.ReadToEndAsync(3, TimeSpan.FromSeconds(4));

        Assert.Equal(sent.Length, received.Length);
        Assert.Equal(sent, received);
        await rig.Relay.WaitAsync(Patience);
    }
}
