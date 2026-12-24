using System.IO.Pipelines;
using System.Threading;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A duplex stream that reads what was written to it, unless it is cut or made to fail.</summary>
internal sealed class LoopbackStream : Stream
{
    private readonly Pipe _pipe = new();

    public bool IsDisposed { get; private set; }

    public Exception? ReadError { get; set; }

    /// <summary>While set and not completed, the transport takes no writes.</summary>
    public TaskCompletionSource? Held { get; set; }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>The peer goes away.</summary>
    public void Cut() => _pipe.Writer.Complete();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ReadResult result = await _pipe.Reader.ReadAsync(cancellationToken);
        if (ReadError is { } error)
        {
            throw error;
        }

        int count = (int)Math.Min(buffer.Length, result.Buffer.Length);
        var slice = result.Buffer.Slice(0, count);
        foreach (ReadOnlyMemory<byte> part in slice)
        {
            part.CopyTo(buffer);
            buffer = buffer[part.Length..];
        }

        _pipe.Reader.AdvanceTo(slice.End);
        return count;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Held is { } held)
        {
            await held.Task.WaitAsync(cancellationToken);
        }

        try
        {
            await _pipe.Writer.WriteAsync(buffer, cancellationToken);
        }
        catch (InvalidOperationException)
        {
            throw new IOException("the peer is gone");
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override ValueTask DisposeAsync()
    {
        IsDisposed = true;
        return base.DisposeAsync();
    }
}

/// <summary>The server's side of one channel in <see cref="FakeEngine"/>.</summary>
internal sealed class FakeChannel(FakeEngine engine, uint id)
{
    public uint Id { get; } = id;

    public List<ChannelRequest> Requests { get; } = [];

    /// <summary>Bytes the client may still be sent: one window for data and extended data.</summary>
    public int ReceiveWindow { get; set; } = FakeEngine.Window;

    public int SendWindow { get; set; } = FakeEngine.Window;

    public long StdoutLeft { get; set; }

    public long StderrLeft { get; set; }

    public long Received { get; set; }

    public bool Echo { get; set; }

    public Queue<byte[]> Echoed { get; } = new();

    public bool EofReceived { get; set; }

    /// <summary>Hold the end of the session until the client has sent end of file.</summary>
    public bool WaitForEof { get; set; }

    public bool CloseReceived { get; set; }

    /// <summary>The engine has processed the peer's close: it takes no more data, though no event has said so yet.</summary>
    public bool Gone { get; set; }

    /// <summary>Completes when data is offered to a channel that is <see cref="Gone"/>.</summary>
    public TaskCompletionSource Refused { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public bool Closed { get; set; }

    public byte[] StdoutBytes { get; set; } = [];

    public int StdoutOffset { get; set; }

    /// <summary>Run once the outputs are sent; raises the end of the session.</summary>
    public Action<FakeChannel>? Finish { get; set; }

    public void Exit(uint status) => engine.Raise(new ChannelRequestReceived(Id, new ExitStatusRequest(status), wantReply: false));

    public void Signal(string name) =>
        engine.Raise(new ChannelRequestReceived(Id, new ExitSignalRequest(name, false, string.Empty, string.Empty), wantReply: false));

    public void Close()
    {
        Closed = true;
        engine.Raise(new ChannelEofReceived(Id));
        engine.Raise(new ChannelClosed(Id));
    }
}

/// <summary>A scripted client engine with its server built in. Anything that needs the peer puts a byte in the output; the loopback
/// transport returns it, and the arrival is the peer's turn.</summary>
internal sealed class FakeEngine : IProtocolEngine
{
    public const int Window = 256 * 1024;
    public const int Packet = 32 * 1024;

    private readonly Queue<SshEvent> _events = new();
    private readonly List<byte> _output = [];
    private uint _next;

    public Dictionary<uint, FakeChannel> Channels { get; } = [];

    /// <summary>Called for exec and subsystem requests to script the session.</summary>
    public Action<FakeChannel, ChannelRequest>? OnStart { get; set; }

    public Func<ChannelRequest, bool> Grants { get; set; } = _ => true;

    public bool RefuseOpen { get; set; }

    /// <summary>Leave channel opens unanswered until <see cref="ConfirmOpen"/>.</summary>
    public bool HoldOpen { get; set; }

    /// <summary>The server stops reading: no more window for the client.</summary>
    public bool Stall { get; set; }

    /// <summary>Record a close without answering it.</summary>
    public bool HoldClose { get; set; }

    /// <summary>End the connection in the same step that asks for the password.</summary>
    public SshException? EndAfterPasswordQuestion { get; set; }

    public SshPasswordCredential? Password { get; set; }

    public byte[]? ProvidedPassword { get; private set; }

    public bool Disposed { get; private set; }

    public SshDisconnectReason? Disconnected { get; private set; }

    public int Eofs { get; private set; }

    public SshEnginePhase Phase { get; private set; }

    public bool IsInputPaused { get; private set; }

    public TimeSpan? NextDeadline { get; set; }

    /// <summary>Bytes of output, on top of anything else, that wait for the transport.</summary>
    public int Backlog { get; set; }

    public ReadOnlyMemory<byte> Output => Backlog > 0 ? new byte[Backlog] : _output.ToArray();

    public static SshPublicKey HostKey { get; } = MakeHostKey();

    public void Raise(SshEvent sshEvent) => _events.Enqueue(sshEvent);

    /// <summary>The driver running this engine, for <see cref="Post"/>.</summary>
    public RecursiveAI.OneSsh.Runtime.SshDriver? Driver { get; set; }

    /// <summary>Raises an event from outside the engine's calls: it is read once the driver next looks.</summary>
    public void Post(SshEvent sshEvent)
    {
        lock (Driver!.Gate)
        {
            _events.Enqueue(sshEvent);
            Kick();
            Driver.AfterEngineCall();
        }
    }

    public void Kick()
    {
        if (_output.Count == 0)
        {
            _output.Add(1);
        }
    }

    public void Start(TimeSpan now)
    {
        Phase = SshEnginePhase.Authentication;
        IsInputPaused = true;
        Raise(new HostKeyVerificationRequired(HostKey, null, "ssh-ed25519"));
    }

    public void AcceptHostKey()
    {
        if (Password is not null)
        {
            Raise(new PasswordRequired(Password));
            if (EndAfterPasswordQuestion is { } error)
            {
                End(error);
            }
        }
        else
        {
            Authenticate();
        }
    }

    public void ProvidePassword(ReadOnlySpan<byte> password)
    {
        ProvidedPassword = password.ToArray();
        Authenticate();
    }

    public void RejectHostKey(SshHostKeyException error) => End(error);

    public void Disconnect(SshDisconnectReason reason, string description)
    {
        Disconnected = reason;
        _output.Add(2);
        End(new SshDisconnectedException(reason, description, byPeer: false));
    }

    public void Receive(ReadOnlySpan<byte> data, TimeSpan now)
    {
        if (data.IsEmpty || Stall || Phase != SshEnginePhase.Connection)
        {
            return;
        }

        foreach (FakeChannel channel in Channels.Values)
        {
            if (channel.SendWindow < Window && !channel.Closed)
            {
                channel.SendWindow = Window;
                Raise(new ChannelWindowAvailable(channel.Id));
            }
        }
    }

    public void ReceiveEndOfStream(TimeSpan now) =>
        End(new SshDisconnectedException(SshDisconnectReason.ConnectionLost, "the transport closed", byPeer: true));

    public void Advance(TimeSpan now)
    {
        if (NextDeadline is { } deadline && now >= deadline)
        {
            End(new SshDisconnectedException(SshDisconnectReason.ByApplication, "authentication timed out", byPeer: false));
        }
    }

    public void ConsumeOutput(int count)
    {
        if (Backlog > 0)
        {
            Backlog -= count;
        }
        else
        {
            _output.RemoveRange(0, count);
        }
    }

    public bool TryReadEvent(out SshEvent sshEvent)
    {
        if (_events.TryDequeue(out SshEvent? queued))
        {
            sshEvent = queued;
            return true;
        }

        if (Phase == SshEnginePhase.Connection)
        {
            foreach (FakeChannel channel in Channels.Values)
            {
                if (Generate(channel) is { } generated)
                {
                    sshEvent = generated;
                    return true;
                }
            }
        }

        sshEvent = null!;
        return false;
    }

    public uint OpenChannel(ChannelOpenData data)
    {
        uint id = _next++;
        if (RefuseOpen)
        {
            Raise(new ChannelOpenFailed(id, SshChannelOpenFailureReason.AdministrativelyProhibited, "no"));
        }
        else
        {
            Channels.Add(id, new FakeChannel(this, id));
            if (!HoldOpen)
            {
                Raise(new ChannelOpened(id));
            }
        }

        Kick();
        return id;
    }

    public void ConfirmOpen(uint channel)
    {
        Raise(new ChannelOpened(channel));
        Kick();
    }

    public void SendChannelRequest(uint channel, ChannelRequest request, bool wantReply)
    {
        FakeChannel state = Channels[channel];
        state.Requests.Add(request);
        bool granted = Grants(request);
        if (wantReply)
        {
            Raise(new ChannelReplyReceived(channel, granted));
        }

        if (granted && request is ExecRequest or SubsystemRequest)
        {
            OnStart?.Invoke(state, request);
        }

        Kick();
    }

    public int SendData(uint channel, ReadOnlySpan<byte> data, uint? extendedDataType)
    {
        FakeChannel state = Channels[channel];
        if (state.Gone)
        {
            state.Refused.TrySetResult();
            throw new InvalidOperationException($"Channel {channel} is closed.");
        }

        int count = Math.Min(Math.Min(data.Length, state.SendWindow), Packet);
        if (count == 0 || _output.Count > 16)
        {
            Kick();
            return 0;
        }

        state.SendWindow -= count;
        state.Received += count;
        if (state.Echo)
        {
            state.Echoed.Enqueue(data[..count].ToArray());
        }

        Kick();
        return count;
    }

    public void ConsumeData(uint channel, int count)
    {
        Channels[channel].ReceiveWindow += count;
        Assert.True(Channels[channel].ReceiveWindow <= Window, "credited more than was sent");
        Kick();
    }

    public void SendEof(uint channel)
    {
        Eofs++;
        Channels[channel].EofReceived = true;
        Kick();
    }

    public void CloseChannel(uint channel)
    {
        FakeChannel state = Channels[channel];
        state.CloseReceived = true;
        state.StdoutLeft = state.StderrLeft = 0;
        state.Finish = null;
        if (!state.Closed && !HoldClose)
        {
            state.Close();
        }

        Kick();
    }

    public void RejectChannel(uint channel, SshChannelOpenFailureReason reason)
    {
        Rejected.Enqueue(channel);
        Kick();
    }

    /// <summary>Channels the client refused.</summary>
    public System.Collections.Concurrent.ConcurrentQueue<uint> Rejected { get; } = new();

    /// <summary>The global requests sent. Nothing is answered unless a test raises the reply.</summary>
    public System.Collections.Concurrent.ConcurrentQueue<GlobalRequest> Globals { get; } = new();

    public ReadOnlyMemory<byte> SessionId { get; } = new byte[] { 1, 2, 3, 4 };

    public void SendGlobalRequest(GlobalRequest request)
    {
        Globals.Enqueue(request);
        Kick();
    }

    public void ReplyToChannelRequest(uint channel, bool success)
    {
    }

    public List<bool> GlobalReplies { get; } = [];

    public void ReplyToGlobalRequest(bool success) => GlobalReplies.Add(success);

    public void ProvideSignature(ReadOnlySpan<byte> signatureBlob) => Authenticate();

    public void FailSignature() => End(new SshAuthenticationException("u", ["publickey"], ["publickey"]));

    public void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword)
    {
    }

    public void RespondToPrompts(IReadOnlyList<byte[]> responses)
    {
    }

    public void SkipCredential()
    {
    }

    public void Dispose() => Disposed = true;

    private static SshPublicKey MakeHostKey()
    {
        using var writer = new SshWriter();
        writer.WriteString("ssh-ed25519");
        using var key = Ed25519PrivateKey.Generate();
        writer.WriteString(key.PublicKey.ToArray());
        return SshPublicKey.Parse(writer.ToArray());
    }

    private void Authenticate()
    {
        IsInputPaused = false;
        Phase = SshEnginePhase.Connection;
        Raise(new Authenticated("u"));
    }

    private void End(SshException error)
    {
        if (Phase != SshEnginePhase.Closed)
        {
            Phase = SshEnginePhase.Closed;
            IsInputPaused = false;
            Raise(new ConnectionClosed(error));
        }
    }

    private SshEvent? Generate(FakeChannel channel)
    {
        if (channel.Closed)
        {
            return null;
        }

        int room = Math.Min(channel.ReceiveWindow, Packet);
        if (channel.Echoed.TryPeek(out byte[]? echoed) && room >= echoed.Length)
        {
            channel.Echoed.Dequeue();
            return Data(channel, null, echoed);
        }

        if (room > 0 && channel.StderrLeft > 0)
        {
            int count = (int)Math.Min(room, channel.StderrLeft);
            channel.StderrLeft -= count;
            return Data(channel, 1, new byte[count]);
        }

        if (room > 0 && channel.StdoutOffset < channel.StdoutBytes.Length)
        {
            int count = Math.Min(room, channel.StdoutBytes.Length - channel.StdoutOffset);
            channel.StdoutOffset += count;
            return Data(channel, null, channel.StdoutBytes.AsMemory(channel.StdoutOffset - count, count));
        }

        if (room > 0 && channel.StdoutLeft > 0)
        {
            int count = (int)Math.Min(room, channel.StdoutLeft);
            channel.StdoutLeft -= count;
            return Data(channel, null, new byte[count]);
        }

        bool sent = channel.StderrLeft == 0 && channel.StdoutLeft == 0 && channel.StdoutOffset == channel.StdoutBytes.Length
            && channel.Echoed.Count == 0;
        if (sent && (!channel.WaitForEof || channel.EofReceived) && channel.Finish is { } finish)
        {
            channel.Finish = null;
            finish(channel);
            return _events.TryDequeue(out SshEvent? next) ? next : null;
        }

        return null;
    }

    private static ChannelDataReceived Data(FakeChannel channel, uint? type, ReadOnlyMemory<byte> data)
    {
        channel.ReceiveWindow -= data.Length;
        return new ChannelDataReceived { Channel = channel.Id, ExtendedDataType = type, Data = data };
    }
}
