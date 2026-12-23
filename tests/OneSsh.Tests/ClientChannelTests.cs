using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>The client over the real connection layer, with a second one as its server and no transport protocol between.</summary>
public class ClientChannelTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task ManyLargeCommandsOnOneConnectionKeepTheirWindow()
    {
        const int Output = 200 * 1024;
        var limits = SshLimits.Default with { MaxBufferedBytes = 1024 * 1024, MaxChannels = 4, ChannelWindowSize = 256 * 1024 };
        var engine = new LayerEngine(limits, Output);
        var settings = new SshClientSettings
        {
            Host = "example.test",
            UserName = "u",
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            Limits = limits,
        };
        await using SshConnection connection = await SshConnection.ConnectAsync(engine, new LoopbackStream(), settings, default).WaitAsync(Patience);

        for (int i = 0; i < 40; i++)
        {
            await using SshSession session = await connection.ExecuteAsync("x").WaitAsync(Patience);

            // The server has closed the channel before any of the output is read.
            Assert.Equal(0, (await session.WaitForExitAsync().WaitAsync(Patience)).Status);
            using var output = new MemoryStream();
            await session.StandardOutput.CopyToAsync(output).WaitAsync(Patience);
            Assert.Equal(Output, output.Length);
        }

        Assert.Equal(40, engine.InitialWindows.Count);
        Assert.All(engine.InitialWindows, window => Assert.Equal(256u * 1024, window));
    }

    /// <summary>Every command writes <paramref name="output"/> bytes, exits with 0 and closes.</summary>
    private sealed class LayerEngine(SshLimits limits, int output) : IProtocolEngine
    {
        private readonly ConnectionTestHost _client = new(SshRole.Client, limits: limits);
        private readonly ConnectionTestHost _server = new(SshRole.Server, new SshSessionPolicy { AllowExec = true }, limits);
        private readonly Dictionary<uint, int> _left = [];
        private bool _authenticated;
        private bool _outputPending;

        public List<uint> InitialWindows { get; } = [];

        public SshEnginePhase Phase { get; private set; }

        public bool IsInputPaused => false;

        public TimeSpan? NextDeadline => null;

        // One byte through the loopback transport gives the server its turn.
        public ReadOnlyMemory<byte> Output => _outputPending || _client.Sent.Count > 0 ? new byte[] { 1 } : default;

        public void Start(TimeSpan now) => Phase = SshEnginePhase.Connection;

        public void ConsumeOutput(int count) => _outputPending = false;

        public void Receive(ReadOnlySpan<byte> data, TimeSpan now)
        {
            if (!data.IsEmpty)
            {
                Exchange();
            }
        }

        public bool TryReadEvent([NotNullWhen(true)] out SshEvent? sshEvent)
        {
            if (!_authenticated)
            {
                _authenticated = true;
                sshEvent = new Authenticated("u");
                return true;
            }

            return _client.Events.TryDequeue(out sshEvent);
        }

        private void Exchange()
        {
            do
            {
                foreach (byte[] payload in _client.TakeSent())
                {
                    if (payload[0] == (byte)SshMessageNumber.ChannelOpen)
                    {
                        // RFC 4254 §5.1: type, sender channel, initial window size.
                        int type = (int)BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
                        InitialWindows.Add(BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1 + 4 + type + 4)));
                    }

                    _server.Layer.Receive(payload);
                }

                Serve();
                foreach (byte[] payload in _server.TakeSent())
                {
                    _client.Layer.Receive(payload);
                }
            }
            while (_client.Sent.Count > 0);

            Assert.Null(_client.Error);
            Assert.Null(_server.Error);
        }

        private void Serve()
        {
            while (_server.Events.TryDequeue(out SshEvent? sshEvent))
            {
                switch (sshEvent)
                {
                    case ChannelOpenRequested open:
                        _server.Layer.AcceptChannel(open.Channel);
                        break;
                    case ChannelRequestReceived request:
                        _server.Layer.ReplyToRequest(request.Channel, true);
                        _left.Add(request.Channel, output);
                        break;
                }
            }

            foreach ((uint channel, int left) in _left.ToArray())
            {
                int sent = left == 0 ? 0 : _server.Layer.SendData(channel, new byte[left], null);
                if (sent == left)
                {
                    _left.Remove(channel);
                    _server.Layer.SendRequest(channel, new ExitStatusRequest(0), false);
                    _server.Layer.SendEof(channel);
                    _server.Layer.CloseChannel(channel);
                }
                else
                {
                    _left[channel] = left - sent;
                }
            }
        }

        public void Disconnect(SshDisconnectReason reason, string description) => Phase = SshEnginePhase.Closed;

        public void ReceiveEndOfStream(TimeSpan now) => Phase = SshEnginePhase.Closed;

        public void Advance(TimeSpan now)
        {
        }

        public uint OpenChannel(ChannelOpenData data) => Kick(_client.Layer.OpenChannel(data));

        public void SendChannelRequest(uint channel, ChannelRequest request, bool wantReply)
        {
            _client.Layer.SendRequest(channel, request, wantReply);
            _outputPending = true;
        }

        public void ConsumeData(uint channel, int count)
        {
            _client.Layer.ConsumeData(channel, count);
            _outputPending |= _client.Sent.Count > 0;
        }

        public void CloseChannel(uint channel) => _client.Layer.CloseChannel(channel);

        public void SendEof(uint channel) => _client.Layer.SendEof(channel);

        public int SendData(uint channel, ReadOnlySpan<byte> data, uint? extendedDataType) => _client.Layer.SendData(channel, data, extendedDataType);

        public void RejectChannel(uint channel, SshChannelOpenFailureReason reason) => _client.Layer.RejectChannel(channel, reason, string.Empty);

        public void ReplyToChannelRequest(uint channel, bool success) => _client.Layer.ReplyToRequest(channel, success);

        public void ReplyToGlobalRequest(bool success) => _client.Layer.ReplyToGlobalRequest(success, default);

        public void AcceptHostKey()
        {
        }

        public void RejectHostKey(SshHostKeyException error)
        {
        }

        public void ProvideSignature(ReadOnlySpan<byte> signatureBlob)
        {
        }

        public void FailSignature()
        {
        }

        public void ProvidePassword(ReadOnlySpan<byte> password)
        {
        }

        public void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword)
        {
        }

        public void RespondToPrompts(IReadOnlyList<byte[]> responses)
        {
        }

        public void SkipCredential()
        {
        }

        public void Dispose()
        {
            _client.Layer.Dispose();
            _server.Layer.Dispose();
        }

        private uint Kick(uint channel)
        {
            _outputPending = true;
            return channel;
        }
    }
}
