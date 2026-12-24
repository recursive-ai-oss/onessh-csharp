using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Authentication;

namespace OneSsh.Fuzz.Engine;

/// <summary>The whole engine as a client against a server that may say anything: authentication answers, channel opens of every
/// kind, requests, data and rekeys. Checked on every step: nothing secret before the host key is accepted; no channel before the
/// server's SSH_MSG_USERAUTH_SUCCESS; nothing opened by the server that the client did not ask for; strict key exchange's sequence
/// numbers and first exchange; bounded memory; and nothing thrown.</summary>
internal static class EngineClientTarget
{
    private static readonly string[][] Methods =
    [
        ["publickey", "password", "keyboard-interactive"], ["password"], ["publickey"], ["keyboard-interactive"], [], ["hostbased", "gssapi-with-mic"],
    ];

    private static readonly uint[] Ports = [8080, 0, 22, 9000];
    private static readonly string[] Paths = ["/run/a", "/run/b"];

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        foreach ((string name, byte[] seed) in Seeds.Client())
        {
            File.WriteAllBytes(Path.Combine(directory, name), seed);
        }
    }

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            return;
        }

        using var run = new Session(new Script(data.ToArray()));
        run.Play();
    }

    private sealed class Session : IDisposable
    {
        private readonly Script _script;
        private readonly Link _link;
        private readonly bool _automatic;
        private readonly bool _authenticate;

        private SshEvent? _question;
        private readonly List<ChannelOpenRequested> _opens = [];
        private readonly Queue<bool> _globals = new();
        private readonly Dictionary<uint, int> _requests = [];
        private readonly Dictionary<uint, int> _unconsumed = [];

        // What the client has been told and has asked for, which is what the rules are held against.
        private bool _hostKeyAccepted;
        private bool _succeeded;
        private bool _attempted;
        private bool _x11Asked;
        private bool _agentAsked;
        private readonly HashSet<uint> _ports = [];
        private readonly HashSet<string> _paths = [];

        public Session(Script script)
        {
            _script = script;
            int shape = script.Byte();
            int more = script.Byte();
            _automatic = (shape & 2) == 0;
            _authenticate = (more & 1) == 0;
            int protection = script.Byte() % Link.ProtectionCount;
            _link = new Link(SshRole.Client, strict: (shape & 1) == 0, keyExchange: shape >> 2, compression: (shape >> 4) & 3, smallRekey: (shape & 64) != 0, protection);
        }

        public void Play()
        {
            if (_automatic)
            {
                Pump();
                if (_authenticate && !_link.Closed && !_link.Peer.IsClosed && _hostKeyAccepted)
                {
                    _link.Peer.Send(new ServiceAcceptMessage("ssh-userauth"));
                    Pump();
                    Succeed();
                    Pump();
                }
            }

            for (int steps = 0; !_script.Done && !_link.Closed && steps < 400; steps++)
            {
                int op = _script.Byte();
                Step(op & 31);
                _link.ReadEvents(Handle);
                if ((op & 128) == 0)
                {
                    Pump();
                }

                Check();
            }

            Pump();
            Check();
        }

        public void Dispose() => _link.Dispose();

        private void Succeed()
        {
            _succeeded = true;
            _link.Peer.Send(new UserAuthSuccessMessage());
        }

        private void Pump()
        {
            for (int i = 0; i < 2000; i++)
            {
                _link.ReadEvents(Handle);
                _link.Flush();
                if (!DeliverToEngine() && !DeliverToPeer())
                {
                    break;
                }
            }

            _link.CheckQuiet();
        }

        private bool DeliverToEngine()
        {
            bool delivered = _link.DeliverToEngine(Handle);
            if (delivered)
            {
                Check();
            }

            return delivered;
        }

        private bool DeliverToPeer()
        {
            bool delivered = _link.DeliverToPeer();
            while (_link.Peer.Received.TryDequeue(out byte[]? message))
            {
                Link.Require(_hostKeyAccepted, "a service or authentication message was sent before the host key was accepted");
                _attempted |= message[0] == 50;
                Link.Require(message[0] < 80 || _succeeded, "a connection message was sent before authentication");
            }

            return delivered;
        }

        private void Check()
        {
            _link.CheckMemory();
            Link.Require(_succeeded || _link.Connection.ChannelCount == 0, "a channel exists before authentication");
            Link.Require(_succeeded || _link.Engine.Phase != SshEnginePhase.Connection, "the engine is authenticated without the server's success");
            Link.Require(_hostKeyAccepted || _link.Engine.Phase is not (SshEnginePhase.Authentication or SshEnginePhase.Connection),
                "authentication started without an accepted host key");
        }

        private void Handle(SshEvent sshEvent)
        {
            switch (sshEvent)
            {
                case HostKeyVerificationRequired or PasswordRequired or PasswordChangeRequired or KeyboardInteractivePrompted
                    or SignatureRequired or GssapiTokenRequired:
                    _question = sshEvent;
                    if (_automatic)
                    {
                        Answer(0);
                    }

                    break;
                case Authenticated:
                    // A server may answer before it has read the request, so the peer need not have seen it yet.
                    Link.Require(_succeeded && (_attempted || _link.Unread), "authenticated without an attempt the server accepted");
                    break;
                case ChannelOpenRequested open:
                    Link.Require(_succeeded, "the server opened a channel before authentication");
                    Link.Require(open.Data switch
                    {
                        X11OpenData => _x11Asked,
                        AuthAgentOpenData => _agentAsked,
                        ForwardedTcpipOpenData tcp => _ports.Contains(tcp.Port),
                        ForwardedStreamLocalOpenData local => _paths.Contains(local.SocketPath),
                        _ => false,
                    }, $"the server opened a '{open.Data.ChannelType}' channel that was not asked for");
                    _opens.Add(open);
                    break;
                case ChannelRequestReceived request:
                    Link.Require(_succeeded && request.Request is ExitStatusRequest or ExitSignalRequest or XonXoffRequest or EndOfWriteRequest,
                        "the client took a request that only a server takes");
                    if (request.WantReply)
                    {
                        _requests[request.Channel] = _requests.GetValueOrDefault(request.Channel) + 1;
                    }

                    break;
                case GlobalRequestReceived global:
                    Link.Require(_succeeded && global.Request is HostKeysRequest, "the client took a global request that only a server takes");
                    if (global.WantReply)
                    {
                        _globals.Enqueue(true);
                    }

                    break;
                case ChannelDataReceived received:
                    Link.Require(_succeeded, "channel data arrived before authentication");
                    int held = _unconsumed.GetValueOrDefault(received.Channel) + received.Data.Length;
                    _unconsumed[received.Channel] = held;
                    Link.Require(held <= Link.Limits.MaxBufferedBytes + (Link.Limits.MaxChannels * Link.Limits.ChannelMaxPacketSize),
                        "a channel holds more unread data than the bound");
                    break;
                case ChannelClosed closed:
                    _requests.Remove(closed.Channel);
                    break;
                case ConnectionClosed:
                    _question = null;
                    break;
                default:
                    break;
            }
        }

        private void Answer(int choice)
        {
            SshEngine engine = _link.Engine;
            if (_link.Closed || _question is not { } question)
            {
                return;
            }

            _question = null;
            switch (question)
            {
                case HostKeyVerificationRequired:
                    if (choice == 255)
                    {
                        engine.RejectHostKey(new SshHostKeyUnknownException("host", 22, FuzzKeys.Host.PublicKey));
                    }
                    else
                    {
                        _hostKeyAccepted = true;
                        engine.AcceptHostKey();
                    }

                    break;
                case PasswordRequired:
                    if ((choice & 1) == 0)
                    {
                        engine.ProvidePassword("password"u8);
                    }
                    else
                    {
                        engine.SkipCredential();
                    }

                    break;
                case PasswordChangeRequired:
                    if ((choice & 1) == 0)
                    {
                        engine.ProvideNewPassword("password"u8, "changed"u8);
                    }
                    else
                    {
                        engine.SkipCredential();
                    }

                    break;
                case KeyboardInteractivePrompted prompted:
                    if ((choice & 1) == 0)
                    {
                        engine.RespondToPrompts([.. prompted.Prompts.Select(_ => "1"u8.ToArray())]);
                    }
                    else
                    {
                        engine.SkipCredential();
                    }

                    break;
                case SignatureRequired signature:
                    if (choice == 255)
                    {
                        engine.FailSignature();
                    }
                    else
                    {
                        engine.ProvideSignature(FuzzKeys.Sign(FuzzKeys.User, signature.Algorithm, signature.Data));
                    }

                    break;
                default:
                    engine.SkipCredential();
                    break;
            }
        }

        private void Step(int op)
        {
            SshEngine engine = _link.Engine;
            Peer peer = _link.Peer;
            switch (op)
            {
                case 0:
                    Answer(_script.Byte());
                    break;
                case 1:
                    AnswerOpen();
                    break;
                case 2:
                    Reply();
                    break;
                case 3:
                    if (_globals.TryDequeue(out _))
                    {
                        engine.ReplyToGlobalRequest(_script.Bit());
                    }

                    break;
                case 4:
                    Consume();
                    break;
                case 5:
                    for (int i = _script.Byte() % 8; i >= 0 && !_link.Closed; i--)
                    {
                        _link.Flush();
                        if (_script.Bit() ? DeliverToEngine() : DeliverToPeer())
                        {
                        }
                    }

                    break;
                case 6:
                    Raw(_script.Bytes(_script.Byte()), force: false);
                    break;
                case 7:
                    Raw(_script.Bytes(_script.Byte()), force: true);
                    break;
                case 8:
                    Authentication();
                    break;
                case 9:
                    Open();
                    break;
                case 10:
                    Request();
                    break;
                case 11:
                    byte[] data = new byte[_script.Byte() * 64];
                    uint target = (uint)_script.Byte() % 6;
                    for (int i = _script.Byte() % 24; i >= 0; i--)
                    {
                        peer.SendPayload(DataPayload(target, data, _script.Bit()));
                    }

                    break;
                case 12:
                    ChannelControl();
                    break;
                case 13:
                    Global();
                    break;
                case 14:
                    Application();
                    break;
                case 15:
                    if (engine.Phase is SshEnginePhase.Authentication or SshEnginePhase.Connection)
                    {
                        if (_script.Bit())
                        {
                            engine.RequestKeyExchange();
                        }
                        else if (!peer.IsClosed && peer.IsEstablished)
                        {
                            peer.Transport.RequestKeyExchange();
                        }
                    }

                    break;
                case 16:
                    _link.Advance(TimeSpan.FromSeconds((_script.Byte() % 6) switch { 0 => 1, 1 => 3, 2 => 30, 3 => 121, 4 => 3601, _ => 0 }));
                    break;
                case 17:
                    _link.Reading = !_link.Reading;
                    break;
                case 18:
                    _link.Push(Handle);
                    break;
                default:
                    Other();
                    break;
            }
        }

        // A success the script sends by itself, as raw bytes, counts as the server's success too.
        private void Raw(byte[] payload, bool force)
        {
            if (payload.Length > 0 && payload[0] == 52)
            {
                _succeeded = true;
            }

            if (force)
            {
                _link.Peer.Force(payload);
            }
            else
            {
                _link.Peer.SendPayload(payload);
            }
        }

        private void Authentication()
        {
            int kind = _script.Byte();
            string[] methods = Methods[_script.Byte() % Methods.Length];
            Peer peer = _link.Peer;
            switch (kind % 8)
            {
                case 0:
                    Succeed();
                    break;
                case 1:
                    peer.Send(new UserAuthFailureMessage(methods, (kind & 128) != 0));
                    break;
                case 2:
                    peer.Send(new UserAuthPkOkMessage("ssh-ed25519", FuzzKeys.User.PublicKey.Blob));
                    break;
                case 3:
                    peer.Send(new UserAuthPasswdChangeReqMessage("expired"));
                    break;
                case 4:
                    peer.Send(new UserAuthInfoRequestMessage("n", "", "", [.. Enumerable.Range(0, (kind >> 3) % 3).Select(_ => new SshPrompt("p", false))]));
                    break;
                case 5:
                    peer.Send(new UserAuthBannerMessage("hello"));
                    break;
                case 6:
                    peer.Send(new ServiceAcceptMessage((kind & 128) != 0 ? "ssh-connection" : "ssh-userauth"));
                    break;
                default:
                    peer.Send(new UserAuthGssapiResponseMessage(RecursiveAI.OneSsh.Gssapi.Kerberos.Mechanism));
                    break;
            }
        }

        private void Open()
        {
            uint sender = (uint)_script.Byte() % 6;
            int size = _script.Byte();
            uint window = (size & 3) switch { 0 => 0u, 1 => 100u, 2 => 1u << 20, _ => uint.MaxValue };
            uint packet = ((size >> 2) & 3) switch { 0 => 32768u, 1 => 1u, 2 => 0u, _ => uint.MaxValue };
            int type = _script.Byte();
            uint port = Ports[_script.Byte() % Ports.Length];
            string path = Paths[_script.Byte() % Paths.Length];
            ChannelOpenData data = (type % 6) switch
            {
                0 => new SessionOpenData(),
                1 => new DirectTcpipOpenData("localhost", port, "127.0.0.1", 1),
                2 => new ForwardedStreamLocalOpenData(path, ""),
                3 => new ForwardedTcpipOpenData("localhost", port, "127.0.0.1", 1),
                4 => new X11OpenData("127.0.0.1", 1),
                _ => new AuthAgentOpenData(),
            };
            _link.Peer.Send(new ChannelOpenMessage(sender, window, packet, data));
        }

        private void Request()
        {
            uint channel = (uint)_script.Byte() % 6;
            int kind = _script.Byte();
            ChannelRequest request = (kind % 6) switch
            {
                0 => new ExitStatusRequest(1),
                1 => new ExitSignalRequest("INT", false, "", ""),
                2 => new XonXoffRequest(true),
                3 => new ShellRequest(),
                4 => new ExecRequest("x"u8.ToArray()),
                _ => new EndOfWriteRequest(),
            };
            _link.Peer.Send(new ChannelRequestMessage(channel, (kind & 128) == 0, request));
        }

        private static byte[] DataPayload(uint channel, byte[] data, bool extended)
        {
            using var writer = new SshWriter();
            if (extended)
            {
                new ChannelExtendedDataMessage(channel, 1, data).Write(writer);
            }
            else
            {
                new ChannelDataMessage(channel, data).Write(writer);
            }

            return writer.ToArray();
        }

        private void ChannelControl()
        {
            uint channel = (uint)_script.Byte() % 6;
            int kind = _script.Byte();
            ISshMessage message = (kind % 7) switch
            {
                0 => new ChannelWindowAdjustMessage(channel, (kind & 128) != 0 ? uint.MaxValue : 1000u),
                1 => new ChannelEofMessage(channel),
                2 => new ChannelCloseMessage(channel),
                3 => new ChannelSuccessMessage(channel),
                4 => new ChannelFailureMessage(channel),
                5 => new ChannelOpenConfirmationMessage(channel, (uint)kind % 6, 4096, 4096),
                _ => new ChannelOpenFailureMessage(channel, SshChannelOpenFailureReason.ConnectFailed, "no", ""),
            };
            _link.Peer.Send(message);
        }

        private void Global()
        {
            int kind = _script.Byte();
            ISshMessage message = (kind % 5) switch
            {
                0 => new GlobalRequestMessage((kind & 128) == 0, new HostKeysRequest([FuzzKeys.Host.PublicKey.Blob])),
                1 => new GlobalRequestMessage((kind & 128) == 0, new KeepAliveRequest()),
                2 => new GlobalRequestMessage((kind & 128) == 0, new TcpipForwardRequest("localhost", 8080)),
                3 => new RequestSuccessMessage(new byte[] { 0, 0, 0x23, 0x28 }),
                _ => new RequestFailureMessage(),
            };
            for (int i = (kind >> 4) & 7; i >= 0; i--)
            {
                _link.Peer.Send(message);
            }
        }

        private void Application()
        {
            SshEngine engine = _link.Engine;
            if (engine.Phase != SshEnginePhase.Connection)
            {
                return;
            }

            int kind = _script.Byte();
            uint channel = (uint)_script.Byte() % 6;
            uint port = Ports[(kind >> 4) % Ports.Length];
            string path = Paths[(kind >> 4) % Paths.Length];
            try
            {
                switch (kind % 11)
                {
                    case 0:
                        engine.OpenChannel((kind & 16) != 0 ? new DirectTcpipOpenData("localhost", 22, "127.0.0.1", 1) : new SessionOpenData());
                        break;
                    case 1:
                        for (int i = (kind >> 3) & 15; i >= 0; i--)
                        {
                            engine.SendData(channel, new byte[4096]);
                        }

                        break;
                    case 2:
                        engine.SendEof(channel);
                        break;
                    case 3:
                        engine.CloseChannel(channel);
                        break;
                    case 4:
                        // A request on a channel that is closing is dropped, so it asks for nothing; counting it anyway only
                        // makes the rule on unasked channels weaker for that run.
                        engine.SendChannelRequest(channel, new X11Request((kind & 16) != 0, "MIT-MAGIC-COOKIE-1", "00ff", 0), true);
                        _x11Asked = true;
                        break;
                    case 5:
                        engine.SendChannelRequest(channel, new AuthAgentRequest(), (kind & 16) != 0);
                        _agentAsked = true;
                        break;
                    case 6:
                        engine.SendChannelRequest(channel, new ShellRequest(), true);
                        break;
                    case 7:
                        engine.SendGlobalRequest(new TcpipForwardRequest("localhost", port), true);
                        _ports.Add(port);
                        if (port == 0)
                        {
                            _ports.Add(9000); // the port the script's REQUEST_SUCCESS names
                        }

                        break;
                    case 8:
                        engine.SendGlobalRequest(new StreamLocalForwardRequest(path), true);
                        _paths.Add(path);
                        break;
                    case 9:
                        engine.SendGlobalRequest(new NoMoreSessionsRequest(), false);
                        break;
                    default:
                        if ((kind & 16) != 0)
                        {
                            engine.SendPing([1, 2, 3]);
                        }
                        else
                        {
                            engine.ConsumeData(channel, 1);
                        }

                        break;
                }
            }
            catch (Exception e) when (e is InvalidOperationException or SshChannelOpenException)
            {
            }
        }

        private void AnswerOpen()
        {
            int choice = _script.Byte();
            if (_link.Closed || _opens.Count == 0)
            {
                return;
            }

            int index = (choice >> 1) % _opens.Count;
            ChannelOpenRequested open = _opens[index];
            _opens.RemoveAt(index);
            if ((choice & 1) == 0)
            {
                _link.Engine.AcceptChannel(open.Channel);
            }
            else
            {
                _link.Engine.RejectChannel(open.Channel, SshChannelOpenFailureReason.ConnectFailed);
            }
        }

        private void Reply()
        {
            if (_link.Closed || _requests.Count == 0)
            {
                return;
            }

            uint channel = _requests.Keys.ElementAt(_script.Byte() % _requests.Count);
            if (_requests[channel] > 0)
            {
                _requests[channel]--;
                _link.Engine.ReplyToChannelRequest(channel, _script.Bit());
            }
        }

        private void Consume()
        {
            if (_link.Closed || _unconsumed.Count == 0)
            {
                return;
            }

            uint channel = _unconsumed.Keys.ElementAt(_script.Byte() % _unconsumed.Count);
            int held = _unconsumed[channel];
            int count = _script.Bit() ? held : held / 2;
            _unconsumed[channel] = held - count;
            try
            {
                _link.Engine.ConsumeData(channel, count);
            }
            catch (InvalidOperationException)
            {
                _unconsumed.Remove(channel);
            }
        }

        private void Other()
        {
            int kind = _script.Byte();
            ISshMessage message = (kind % 4) switch
            {
                0 => new IgnoreMessage(new byte[kind]),
                1 => new DebugMessage(false, "debug", ""),
                2 => new PingMessage(new byte[kind * 16]),
                _ => new ExtInfoMessage([new SshExtension("server-sig-algs", "ssh-ed25519"u8.ToArray())]),
            };
            for (int i = (kind >> 3) & 31; i >= 0; i--)
            {
                _link.Peer.Send(message);
            }
        }
    }
}
