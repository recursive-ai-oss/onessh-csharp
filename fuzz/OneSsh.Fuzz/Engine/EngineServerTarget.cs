using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Fuzz.Engine;

/// <summary>The whole engine as a server, past key exchange into authentication, channels, forwards and rekeying. The input is a
/// header (handshake shape and policy) and then a script of what the client sends, what the application answers and how time
/// passes. Checked on every step: nothing before authentication; no success without an accepted method, nor a method the step
/// does not allow; strict key exchange's sequence numbers and first exchange; nothing beyond the session policy; bounded memory;
/// and nothing thrown.</summary>
internal static class EngineServerTarget
{
    private static readonly string[] Users = ["alice", "alice", "alice", "mallory", "", "alice\0x"];

    private static readonly string[][] Remaining = [["password"], ["publickey"], ["keyboard-interactive"], ["password", "publickey"]];

    private static readonly SshSessionPolicy[] Policies =
    [
        SshSessionPolicy.None,
        new() { AllowShell = true, AllowExec = true, AllowPty = true, AcceptEnvironment = ["LANG"], MaxSessions = 2 },
        new() { Subsystems = ["sftp"] },
        new()
        {
            LocalForwarding = [new SshForwardRule("allowed.example", 22)],
            RemoteForwarding = [new SshForwardRule("localhost", 8080), new SshForwardRule("any.example", 0)],
            LocalStreamForwarding = ["/run/allowed"],
            RemoteStreamForwarding = ["/run/allowed-remote"],
        },
        new() { AllowShell = true, ForcedCommand = "forced", AllowAgentForwarding = true },
        new() { AllowExec = true, AllowShell = true, AllowPty = true, AllowX11Forwarding = true, AllowAgentForwarding = true, Subsystems = ["sftp"] },
    ];

    private static readonly string[] Hosts = ["allowed.example", "ALLOWED.example", "localhost", "any.example", "127.0.0.1", "other.example", "allowed.example.", ""];
    private static readonly uint[] Ports = [22, 8080, 0, 23, 65535, 65558];
    private static readonly string[] Paths = ["/run/allowed", "/run/allowed-remote", "/run/other", "/run/allowed/../other", ""];
    private static readonly string[] Names = ["sftp", "SFTP", "netconf", "LANG", "LD_PRELOAD", "LANG=x", "TERM", ""];

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        foreach ((string name, byte[] seed) in Seeds.Server())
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
        private readonly SshSessionPolicy _policy;

        private SshEvent? _question;
        private readonly List<ChannelOpenRequested> _opens = [];
        private readonly Dictionary<uint, Queue<bool>> _requests = [];
        private readonly Queue<GlobalRequest> _globals = new();
        private readonly Dictionary<uint, int> _unconsumed = [];
        private readonly HashSet<uint> _sessions = [];
        private readonly HashSet<uint> _programs = [];
        private readonly HashSet<uint> _ptys = [];

        // What the application has done, which is what the rules are held against.
        private bool _accepted;
        private int _successes;
        private IReadOnlyList<string> _allowed = ["publickey", "password", "keyboard-interactive", "hostbased"];
        private bool _partial;
        private string? _userName;
        private bool _signedProperly;
        private bool _hostSignedProperly;

        public Session(Script script)
        {
            _script = script;
            int shape = script.Byte();
            int more = script.Byte();
            _automatic = (shape & 2) == 0;
            _policy = Policies[script.Byte() % Policies.Length];
            _link = new Link(SshRole.Server, strict: (shape & 1) == 0, keyExchange: shape >> 2, compression: (shape >> 4) & 3, smallRekey: (shape & 64) != 0, protection: (more >> 1) % Link.ProtectionCount);
            _authenticate = (more & 1) == 0;
        }

        private readonly bool _authenticate;

        public void Play()
        {
            if (_automatic)
            {
                Pump();
                if (_authenticate && !_link.Closed)
                {
                    _link.Peer.Send(new ServiceRequestMessage("ssh-userauth"));
                    PublicKey("alice", sign: true, broken: false);
                    Pump();
                    if (_question is AuthenticationRequested)
                    {
                        Accept();
                        Pump();
                    }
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
            Peer peer = _link.Peer;
            while (peer.Received.TryDequeue(out byte[]? message))
            {
                if (message[0] == 52)
                {
                    Link.Require(_accepted && ++_successes == 1, "SSH_MSG_USERAUTH_SUCCESS was sent without one accepted attempt");
                }

                Link.Require(message[0] < 80 || _accepted, "a connection message was sent before authentication");
            }

            return delivered;
        }

        private void Check()
        {
            _link.CheckMemory();
            Link.Require(_accepted || _link.Connection.ChannelCount == 0, "a channel exists before authentication");
            Link.Require(_accepted || _link.Engine.Phase != SshEnginePhase.Connection, "the engine is authenticated without an accepted attempt");
        }

        private void Handle(SshEvent sshEvent)
        {
            SshEngine engine = _link.Engine;
            switch (sshEvent)
            {
                case SignatureRequired signature:
                    _question = signature;
                    if (_automatic)
                    {
                        Answer(0);
                    }

                    break;
                case AuthenticationRequested requested:
                    CheckAttempt(requested.Attempt);
                    _question = requested;
                    break;
                case GssapiTokenReceived or GssapiMicReceived:
                    _question = sshEvent;
                    break;
                case Authenticated:
                    Link.Require(_accepted, "authenticated without an accepted attempt");
                    break;
                case ChannelOpenRequested open:
                    Link.Require(_accepted, "a channel was offered before authentication");
                    CheckOpen(open);
                    _opens.Add(open);
                    break;
                case ChannelRequestReceived request:
                    Link.Require(_accepted, "a channel request reached the application before authentication");
                    CheckRequest(request);
                    break;
                case GlobalRequestReceived global:
                    Link.Require(_accepted, "a global request reached the application before authentication");
                    CheckGlobal(global.Request);
                    if (global.WantReply)
                    {
                        _globals.Enqueue(global.Request);
                    }

                    break;
                case ChannelDataReceived received:
                    Link.Require(_accepted, "channel data reached the application before authentication");
                    int held = _unconsumed.GetValueOrDefault(received.Channel) + received.Data.Length;
                    _unconsumed[received.Channel] = held;
                    Link.Require(held <= Link.Limits.MaxBufferedBytes + (Link.Limits.MaxChannels * Link.Limits.ChannelMaxPacketSize),
                        "a channel holds more unread data than the bound");
                    break;
                case ChannelClosed closed:
                    _sessions.Remove(closed.Channel);
                    _requests.Remove(closed.Channel);
                    break;
                case ConnectionClosed:
                    _question = null;
                    break;
                default:
                    break;
            }
        }

        private void CheckAttempt(SshAuthenticationAttempt attempt)
        {
            Link.Require(!_accepted, "an attempt was raised after authentication");
            _userName ??= attempt.UserName;
            Link.Require(_userName == attempt.UserName, "the user name changed during authentication");
            string method = attempt switch
            {
                SshNoneAttempt => "none",
                SshPublicKeyAttempt => "publickey",
                SshPasswordAttempt => "password",
                SshKeyboardInteractiveAttempt => "keyboard-interactive",
                SshHostBasedAttempt => "hostbased",
                _ => "gssapi-with-mic",
            };
            Link.Require(method == "none" ? !_partial : _allowed.Contains(method), $"an attempt by '{method}' is not allowed at this step");
            Link.Require(attempt is not SshPublicKeyAttempt { IsSignatureVerified: true } || _signedProperly,
                "a signature that was never made was taken as verified");
            Link.Require(attempt is not SshHostBasedAttempt || _hostSignedProperly, "a host signature that was never made was taken as verified");
        }

        private void CheckOpen(ChannelOpenRequested open)
        {
            switch (open.Data)
            {
                case SessionOpenData:
                    _sessions.Add(open.Channel);
                    Link.Require(_policy.AllowShell || _policy.AllowExec || !_policy.Subsystems.IsEmpty, "a session the policy does not grant");
                    Link.Require(_sessions.Count <= _policy.MaxSessions, "more sessions than the policy grants");
                    break;
                case DirectTcpipOpenData direct:
                    Link.Require(_policy.LocalForwarding.Any(r => (r.Port is null || r.Port == direct.Port)
                        && string.Equals(r.HostPattern, direct.Address, StringComparison.OrdinalIgnoreCase)), "a forward the policy does not grant");
                    break;
                case DirectStreamLocalOpenData local:
                    Link.Require(_policy.LocalStreamForwarding.Contains(local.SocketPath), "a socket forward the policy does not grant");
                    break;
                default:
                    Link.Require(false, "a server was offered a channel type that travels the other way");
                    break;
            }
        }

        private void CheckRequest(ChannelRequestReceived received)
        {
            uint channel = received.Channel;
            Link.Require(_sessions.Contains(channel), "a request on a channel that is no session");
            ChannelRequest asked = received.Replaced ?? received.Request;
            bool program = asked is ShellRequest or ExecRequest or SubsystemRequest;
            bool granted = asked switch
            {
                ShellRequest => _policy.AllowShell,
                ExecRequest => _policy.AllowExec,
                SubsystemRequest subsystem => _policy.Subsystems.Contains(subsystem.Name),
                PtyRequest => _policy.AllowPty && _ptys.Add(channel),
                EnvRequest env => _policy.AcceptEnvironment.Contains(env.Name),
                X11Request => _policy.AllowX11Forwarding,
                AuthAgentRequest => _policy.AllowAgentForwarding,
                WindowChangeRequest => _ptys.Contains(channel),
                SignalRequest or BreakRequest => _programs.Contains(channel),
                EndOfWriteRequest => true,
                _ => false,
            };
            Link.Require(granted, $"a '{asked.RequestType}' request the policy does not grant");
            if (program)
            {
                Link.Require(_programs.Add(channel), "a second program on one session");
                if (_policy.ForcedCommand is { } forced)
                {
                    Link.Require(received.Request is ExecRequest exec && System.Text.Encoding.UTF8.GetString(exec.Command.Span) == forced,
                        "the forced command was not applied");
                }
            }

            if (received.WantReply)
            {
                if (!_requests.TryGetValue(channel, out Queue<bool>? waiting))
                {
                    _requests[channel] = waiting = new Queue<bool>();
                }

                waiting.Enqueue(program);
            }
        }

        private void CheckGlobal(GlobalRequest request) => Link.Require(request switch
        {
            TcpipForwardRequest forward => _policy.RemoteForwarding.Any(r => (r.Port is null || r.Port == forward.Port)
                && string.Equals(r.HostPattern, forward.Address, StringComparison.OrdinalIgnoreCase)),
            StreamLocalForwardRequest forward => _policy.RemoteStreamForwarding.Contains(forward.SocketPath),
            CancelTcpipForwardRequest or CancelStreamLocalForwardRequest => !_policy.RemoteForwarding.IsEmpty || !_policy.RemoteStreamForwarding.IsEmpty,
            HostKeysProveRequest => true,
            _ => false,
        }, "a global request the policy does not grant");

        private void Accept()
        {
            _accepted = true;
            _question = null;
            _link.Engine.AcceptAuthentication(_policy);
        }

        // Answers the question the engine waits on, if the choice fits it.
        private void Answer(int choice)
        {
            SshEngine engine = _link.Engine;
            if (_link.Closed || _question is not { } question)
            {
                return;
            }

            switch (question)
            {
                case SignatureRequired signature:
                    _question = null;
                    if (choice == 255)
                    {
                        engine.FailSignature();
                    }
                    else
                    {
                        engine.ProvideSignature(FuzzKeys.Sign(FuzzKeys.Host, signature.Algorithm, signature.Data));
                    }

                    break;
                case AuthenticationRequested requested:
                    SshAuthenticationAttempt attempt = requested.Attempt;
                    bool query = attempt is SshPublicKeyAttempt { IsSignatureVerified: false };
                    switch (choice % 6)
                    {
                        case 0 when !query:
                            Accept();
                            break;
                        case 1 when query:
                            _question = null;
                            engine.AcceptPublicKey();
                            break;
                        case 2 when !query:
                            _question = null;
                            string[] next = Remaining[(choice >> 3) % Remaining.Length];
                            _partial = true;
                            _allowed = next;
                            engine.AcceptPartialAuthentication(next);
                            break;
                        case 3 when attempt is SshKeyboardInteractiveAttempt:
                            _question = null;
                            SshPrompt[] prompts = [.. Enumerable.Range(0, (choice >> 3) % 3).Select(_ => new SshPrompt("code: ", false))];
                            engine.SendPrompts("name", "", prompts);
                            break;
                        case 4 when attempt is SshPasswordAttempt:
                            _question = null;
                            engine.RequirePasswordChange("expired");
                            break;
                        default:
                            _question = null;
                            engine.RejectAuthentication();
                            break;
                    }

                    break;
                case GssapiTokenReceived:
                    _question = null;
                    if ((choice & 1) == 0)
                    {
                        engine.AcceptGssapiToken([1, 2, 3], (choice & 2) != 0);
                    }
                    else
                    {
                        engine.FailGssapi("no");
                    }

                    break;
                case GssapiMicReceived:
                    _question = null;
                    if ((choice & 1) == 0)
                    {
                        engine.CompleteGssapi("alice@EXAMPLE");
                    }
                    else
                    {
                        engine.FailGssapi("no");
                    }

                    break;
                default:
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
                    ReplyToRequest();
                    break;
                case 3:
                    if (_globals.TryDequeue(out GlobalRequest? global))
                    {
                        bool success = _script.Bit();
                        engine.ReplyToGlobalRequest(success, global is TcpipForwardRequest { Port: 0 } ? [0, 0, 0x1f, 0x90] : []);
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
                    peer.SendPayload(_script.Bytes(_script.Byte()));
                    break;
                case 7:
                    peer.Force(_script.Bytes(_script.Byte()));
                    break;
                case 8:
                    Authenticate();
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
                _sessions.Remove(open.Channel);
                _link.Engine.RejectChannel(open.Channel, SshChannelOpenFailureReason.ConnectFailed);
            }
        }

        private void ReplyToRequest()
        {
            if (_link.Closed || _requests.Count == 0)
            {
                return;
            }

            uint channel = _requests.Keys.ElementAt(_script.Byte() % _requests.Count);
            if (_requests[channel].TryDequeue(out bool program))
            {
                bool success = _script.Bit();
                if (program && !success)
                {
                    _programs.Remove(channel);
                }

                _link.Engine.ReplyToChannelRequest(channel, success);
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
                // The channel was closed from our side, which drops what had not been read.
                _unconsumed.Remove(channel);
            }
        }

        private void Authenticate()
        {
            string user = Users[_script.Byte() % Users.Length];
            int flags = _script.Byte();
            Peer peer = _link.Peer;
            switch (_script.Byte() % 8)
            {
                case 0:
                    peer.Send(new UserAuthRequestMessage(user, "ssh-connection", new NoneAuthMethod()));
                    break;
                case 1:
                    peer.Send(new UserAuthRequestMessage(user, "ssh-connection",
                        new PasswordAuthMethod("pw"u8.ToArray(), (flags & 1) != 0 ? "new"u8.ToArray() : null)));
                    break;
                case 2:
                    PublicKey(user, sign: (flags & 1) != 0, broken: (flags & 2) != 0);
                    break;
                case 3:
                    peer.Send(new UserAuthRequestMessage(user, "ssh-connection", new KeyboardInteractiveAuthMethod()));
                    break;
                case 4:
                    peer.Send(new UserAuthInfoResponseMessage([.. Enumerable.Range(0, flags % 3).Select(_ => "1"u8.ToArray())]));
                    break;
                case 5:
                    HostBased(user, broken: (flags & 2) != 0);
                    break;
                case 6:
                    peer.Send(new UserAuthRequestMessage(user, (flags & 1) != 0 ? "ssh-connection" : "ssh-userauth", new NoneAuthMethod()));
                    break;
                default:
                    peer.Send(new ServiceRequestMessage((flags & 1) != 0 ? "ssh-connection" : "ssh-userauth"));
                    break;
            }
        }

        private void PublicKey(string user, bool sign, bool broken)
        {
            Peer peer = _link.Peer;
            var method = new PublicKeyAuthMethod("ssh-ed25519", FuzzKeys.User.PublicKey.Blob);
            if (sign && !peer.SessionId.IsEmpty)
            {
                byte[] signed = SshSignatures.PublicKeySignedData(peer.SessionId.Span, user, "ssh-connection", method);
                byte[] signature = FuzzKeys.Sign(FuzzKeys.User, "ssh-ed25519", signed);
                if (broken)
                {
                    signature[^1] ^= 1;
                }
                else
                {
                    _signedProperly = true;
                }

                method = new PublicKeyAuthMethod("ssh-ed25519", FuzzKeys.User.PublicKey.Blob, signature);
            }

            peer.Send(new UserAuthRequestMessage(user, "ssh-connection", method));
        }

        private void HostBased(string user, bool broken)
        {
            Peer peer = _link.Peer;
            if (peer.SessionId.IsEmpty)
            {
                return;
            }

            ReadOnlyMemory<byte> key = FuzzKeys.User.PublicKey.Blob;
            byte[] signed = SshSignatures.HostBasedSignedData(peer.SessionId.Span, user, "ssh-connection", "ssh-ed25519", key.Span, "host.example", "root");
            byte[] signature = FuzzKeys.Sign(FuzzKeys.User, "ssh-ed25519", signed);
            if (broken)
            {
                signature[^1] ^= 1;
            }
            else
            {
                _hostSignedProperly = true;
            }

            peer.Send(new UserAuthRequestMessage(user, "ssh-connection", new HostBasedAuthMethod("ssh-ed25519", key, "host.example", "root", signature)));
        }

        private void Open()
        {
            uint sender = (uint)_script.Byte() % 6;
            int size = _script.Byte();
            uint window = (size & 3) switch { 0 => 0u, 1 => 100u, 2 => 1u << 20, _ => uint.MaxValue };
            uint packet = ((size >> 2) & 3) switch { 0 => 32768u, 1 => 1u, 2 => 0u, _ => uint.MaxValue };
            int type = _script.Byte();
            string host = Hosts[_script.Byte() % Hosts.Length];
            uint port = Ports[_script.Byte() % Ports.Length];
            string path = Paths[_script.Byte() % Paths.Length];
            ChannelOpenData data = (type % 7) switch
            {
                0 => new SessionOpenData(),
                1 => new DirectTcpipOpenData(host, port, "127.0.0.1", 1),
                2 => new DirectStreamLocalOpenData(path, "", 0),
                3 => new ForwardedTcpipOpenData(host, port, "127.0.0.1", 1),
                4 => new X11OpenData("127.0.0.1", 1),
                5 => new AuthAgentOpenData(),
                _ => new UnknownChannelOpenData("made-up", Array.Empty<byte>()),
            };
            _link.Peer.Send(new ChannelOpenMessage(sender, window, packet, data));
        }

        private void Request()
        {
            uint channel = (uint)_script.Byte() % 6;
            int kind = _script.Byte();
            string name = Names[_script.Byte() % Names.Length];
            ChannelRequest request = (kind % 14) switch
            {
                0 => new ShellRequest(),
                1 => new ExecRequest(System.Text.Encoding.UTF8.GetBytes(name)),
                2 => new SubsystemRequest(name),
                3 => new PtyRequest("xterm", 80, 24, 0, 0, new byte[] { 0 }),
                4 => new EnvRequest(name, "v"),
                5 => new X11Request(false, "MIT-MAGIC-COOKIE-1", "00ff", 0),
                6 => new AuthAgentRequest(),
                7 => new WindowChangeRequest(1, 1, 0, 0),
                8 => new SignalRequest("INT"),
                9 => new BreakRequest(1),
                10 => new ExitStatusRequest(0),
                11 => new EndOfWriteRequest(),
                12 => new XonXoffRequest(true),
                _ => new UnknownChannelRequest("made-up", Array.Empty<byte>()),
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
            string host = Hosts[_script.Byte() % Hosts.Length];
            uint port = Ports[_script.Byte() % Ports.Length];
            string path = Paths[_script.Byte() % Paths.Length];
            GlobalRequest request = (kind % 8) switch
            {
                0 => new TcpipForwardRequest(host, port),
                1 => new CancelTcpipForwardRequest(host, port),
                2 => new StreamLocalForwardRequest(path),
                3 => new CancelStreamLocalForwardRequest(path),
                4 => new NoMoreSessionsRequest(),
                5 => new KeepAliveRequest(),
                6 => new HostKeysProveRequest([FuzzKeys.Host.PublicKey.Blob]),
                _ => new HostKeysRequest([FuzzKeys.Host.PublicKey.Blob]),
            };
            for (int i = (kind >> 4) & 7; i >= 0; i--)
            {
                _link.Peer.Send(new GlobalRequestMessage((kind & 128) == 0, request));
            }
        }

        // What the application does of its own accord. Commands that do not fit the channel's state throw, as documented.
        private void Application()
        {
            SshEngine engine = _link.Engine;
            if (engine.Phase != SshEnginePhase.Connection)
            {
                return;
            }

            int kind = _script.Byte();
            uint channel = (uint)_script.Byte() % 6;
            try
            {
                switch (kind % 8)
                {
                    case 0:
                        engine.OpenChannel((kind & 16) != 0
                            ? new ForwardedTcpipOpenData("localhost", 8080, "127.0.0.1", 1) : new X11OpenData("127.0.0.1", 1));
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

                        // Closing a channel not yet accepted refuses it, with no further event.
                        if (_opens.RemoveAll(o => o.Channel == channel) > 0)
                        {
                            _sessions.Remove(channel);
                        }

                        break;
                    case 4:
                        engine.SendChannelRequest(channel, new ExitStatusRequest(0), (kind & 16) != 0);
                        break;
                    case 5:
                        engine.SendGlobalRequest(new KeepAliveRequest(), true);
                        break;
                    case 6:
                        engine.ConsumeData(channel, 1);
                        break;
                    default:
                        engine.Disconnect();
                        break;
                }
            }
            catch (Exception e) when (e is InvalidOperationException or SshChannelOpenException)
            {
            }
        }

        private void Other()
        {
            int kind = _script.Byte();
            Peer peer = _link.Peer;
            if (kind % 9 == 8)
            {
                // A number nothing has taken, many times over: each is answered with SSH_MSG_UNIMPLEMENTED.
                for (int i = 0; i < 256; i++)
                {
                    peer.SendPayload([200]);
                }

                return;
            }

            ISshMessage message = (kind % 9) switch
            {
                0 => new IgnoreMessage(new byte[kind]),
                1 => new DebugMessage(false, "debug", ""),
                2 => new PingMessage(new byte[kind * 16]),
                3 => new UserAuthGssapiTokenMessage(new byte[] { 1 }),
                4 => new UserAuthGssapiExchangeCompleteMessage(),
                5 => new UserAuthGssapiMicMessage(new byte[] { 1 }),
                6 => new UserAuthRequestMessage("alice", "ssh-connection", new GssapiWithMicAuthMethod([RecursiveAI.OneSsh.Gssapi.Kerberos.Mechanism])),
                _ => new ExtInfoMessage([new SshExtension("server-sig-algs", "ssh-ed25519"u8.ToArray())]),
            };
            for (int i = (kind >> 3) & 31; i >= 0; i--)
            {
                peer.Send(message);
            }
        }
    }
}
