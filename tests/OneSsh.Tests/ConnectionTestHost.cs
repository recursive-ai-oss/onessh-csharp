using System.Collections.Immutable;
using OneSsh.Fuzz;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Connection;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A connection layer on a host that records what it is asked to send and raise.</summary>
internal sealed class ConnectionTestHost : ILayerHost
{
    public ConnectionTestHost(SshRole role, SshSessionPolicy? policy = null, SshLimits? limits = null, bool authenticated = true,
        ImmutableArray<SshChannelTimeout> timeouts = default)
    {
        Role = role;
        Limits = limits ?? SshLimits.Default;
        Layer = new ConnectionLayer(this, new SshClientEngineOptions
        {
            UserName = "test", Algorithms = null!, ChannelTimeouts = timeouts.IsDefault ? [] : timeouts,
        });
        if (authenticated)
        {
            Layer.Authenticated(policy);
        }
    }

    public ConnectionLayer Layer { get; }

    public SshRole Role { get; }

    public SshLimits Limits { get; }

    public TimeSpan Now { get; set; }

    public ReadOnlyMemory<byte> SessionId => default;

    public ReadOnlyMemory<byte> ServerHostKey => default;

    public string PeerIdentification => "SSH-2.0-test";

    public IReadOnlyList<string> ServerSignatureAlgorithms => [];

    public int PendingOutputBytes { get; set; }

    /// <summary>When set, payloads are only counted, so that sending allocates nothing.</summary>
    public bool CountOnly { get; set; }

    public int SentCount { get; private set; }

    public List<byte[]> Sent { get; } = [];

    public Queue<SshEvent> Events { get; } = new(1024);

    /// <summary>The bytes of each data event, copied as it was raised.</summary>
    public List<(uint Channel, uint? Type, byte[] Data)> Data { get; } = [];

    public SshException? Error { get; private set; }

    public void Send(ISshMessage message)
    {
        using var writer = new RecursiveAI.OneCrypto.Wire.Ssh.SshWriter();
        message.Write(writer);
        SendPayload(writer.ToArray());
    }

    public void SendPayload(ReadOnlySpan<byte> payload)
    {
        SentCount++;

        // Once a test sets a backlog, what is sent adds to it.
        if (PendingOutputBytes > 0)
        {
            PendingOutputBytes += payload.Length;
        }

        if (!CountOnly)
        {
            Sent.Add(payload.ToArray());
        }
    }

    public void Raise(SshEvent sshEvent)
    {
        if (sshEvent is ChannelDataReceived data && !CountOnly)
        {
            Data.Add((data.Channel, data.ExtendedDataType, data.Data.ToArray()));
        }

        Events.Enqueue(sshEvent);
    }

    public void PauseInput() => throw new InvalidOperationException("The connection layer does not pause input.");

    public void ResumeInput() => throw new InvalidOperationException("The connection layer does not pause input.");

    public void Close(SshException error, SshDisconnectReason reason, string description) => Error ??= error;

    public void PeerClosed(SshException error) => Error ??= error;

    public void CompleteAuthentication(string userName, SshSessionPolicy? policy)
    {
    }

    public void Receive(ISshMessage message) => Layer.Receive(MessageDecoders.Encode(message));

    public void PeerData(uint channel, int length) => Layer.Receive(DataPayload(channel, length));

    public static byte[] DataPayload(uint channel, int length, uint? type = null)
    {
        using var writer = new RecursiveAI.OneCrypto.Wire.Ssh.SshWriter();
        if (type is uint code)
        {
            new ChannelExtendedDataMessage(channel, code, new byte[length]).Write(writer);
        }
        else
        {
            new ChannelDataMessage(channel, new byte[length]).Write(writer);
        }

        return writer.ToArray();
    }

    /// <summary>Removes and returns everything sent.</summary>
    public List<byte[]> TakeSent()
    {
        List<byte[]> sent = [.. Sent];
        Sent.Clear();
        return sent;
    }

    public SshMessageNumber[] TakeNumbers() => [.. TakeSent().Select(p => (SshMessageNumber)p[0])];

    public T Next<T>()
        where T : SshEvent => Assert.IsType<T>(Events.Dequeue());

    /// <summary>Has the peer open a channel (its number 100 plus the count) and accepts it.</summary>
    public uint PeerOpens(ChannelOpenData data, uint window = 1 << 20, uint maxPacket = 32768, uint sender = 100)
    {
        Events.Clear();
        Receive(new ChannelOpenMessage(sender, window, maxPacket, data));
        uint id = Next<ChannelOpenRequested>().Channel;
        Layer.AcceptChannel(id);
        TakeSent();
        return id;
    }

    /// <summary>Opens a channel and has the peer confirm it.</summary>
    public uint Opens(ChannelOpenData data, uint window = 1 << 20, uint maxPacket = 32768)
    {
        uint id = Layer.OpenChannel(data);
        Receive(new ChannelOpenConfirmationMessage(id, 200 + id, window, maxPacket));
        Next<ChannelOpened>();
        TakeSent();
        return id;
    }

    /// <summary>Delivers everything each side has sent to the other until neither has more.</summary>
    public static void Pump(ConnectionTestHost a, ConnectionTestHost b)
    {
        while (a.Sent.Count + b.Sent.Count > 0)
        {
            foreach (byte[] payload in a.TakeSent())
            {
                b.Layer.Receive(payload);
            }

            foreach (byte[] payload in b.TakeSent())
            {
                a.Layer.Receive(payload);
            }
        }
    }
}
