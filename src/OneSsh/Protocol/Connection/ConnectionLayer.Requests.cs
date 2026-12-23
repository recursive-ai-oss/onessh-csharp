using System.Linq;
using System.Buffers;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// Channel requests (RFC 4254 §5.4, §6; RFC 4335; PROTOCOL §2.1).
internal sealed partial class ConnectionLayer
{
    private bool _agentForwarded;

    private const int MaxEnvironmentVariables = 128;
    private const int MaxEnvironmentLength = 64 * 1024;
    private const int MaxCookieLength = 1024;

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdefABCDEF");

    private static readonly SearchValues<char> AuthProtocolCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    public void SendRequest(uint id, ChannelRequest request, bool wantReply)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (Find(id) is not { } channel || channel.CloseSent)
        {
            return;
        }

        RequireOpen(channel);
        if (wantReply && channel.Outbound.Count >= Limits.MaxPendingRequests)
        {
            throw new InvalidOperationException(
                $"Channel {id} already has {Limits.MaxPendingRequests} requests awaiting a reply (SshLimits.MaxPendingRequests).");
        }

        // What was typed before a resize or a signal arrives before it.
        FlushHeld(channel);
        Host.Send(new ChannelRequestMessage(channel.RemoteId, wantReply, request));
        NameSession(channel, request);
        if (wantReply)
        {
            channel.Outbound.Enqueue(request);
        }

        switch (request)
        {
            case X11Request x11:
                channel.X11 = x11.SingleConnection ? X11Grant.Single : X11Grant.Any;
                break;
            case AuthAgentRequest:
                channel.Agent = true;
                break;
            case PtyRequest when !IsServer && _keystrokeInterval > TimeSpan.Zero:
                channel.Paced = true;
                break;
        }
    }

    public void ReplyToRequest(uint id, bool success)
    {
        if (Find(id) is not { } channel || channel.CloseSent)
        {
            return;
        }

        InboundRequest pending = channel.Inbound.FirstOrDefault(static r => r.Success is null)
            ?? throw new InvalidOperationException($"Channel {id} has no request awaiting a reply.");
        pending.Success = success;
        if (pending.IsProgram)
        {
            channel.Program = success ? ProgramState.Started : ProgramState.None;
        }

        FlushReplies(channel);
    }

    private void FlushReplies(Channel channel)
    {
        while (channel.Inbound.TryPeek(out InboundRequest? head) && head.Success is bool success)
        {
            channel.Inbound.Dequeue();
            if (head.WantReply)
            {
                Answer(success ? new ChannelSuccessMessage(channel.RemoteId) : new ChannelFailureMessage(channel.RemoteId));
            }

            // RFC 4254 §5.4 leaves open what follows a refusal, and some clients then wait for output for ever. After a refused
            // shell or command the channel has no use, so it is closed; after other refusals clients try something else on it.
            if (!success && head.ClosesOnFailure)
            {
                SendClose(channel);
                Discard(channel);
                return;
            }
        }
    }

    private void OnChannelReply(uint id, bool success)
    {
        Channel channel = Addressed(id);
        if (!channel.Outbound.TryDequeue(out ChannelRequest? request))
        {
            throw Violation("a channel reply arrived with no request awaiting one");
        }

        if (!success)
        {
            if (request is PtyRequest)
            {
                channel.Paced = false;
            }

            if (request is X11Request)
            {
                channel.X11 = X11Grant.None;
            }
            else if (request is AuthAgentRequest && !_agentForwarded)
            {
                channel.Agent = false;
            }
        }
        else if (request is AuthAgentRequest)
        {
            // sshd sets forwarding up once a connection and answers failure to every later session, which it still hands the
            // agent socket (observed). So once accepted, a later refusal takes nothing back.
            _agentForwarded = true;
        }

        if (!channel.CloseSent)
        {
            Host.Raise(new ChannelReplyReceived(id, success));
        }
    }

    private void OnChannelRequest(ChannelRequestMessage message)
    {
        Channel channel = Addressed(message.RecipientChannel);
        if (channel.CloseSent || channel.Doomed)
        {
            // Nothing may follow our close, so there is nothing to answer.
            return;
        }

        bool wantReply = message.WantReply;
        if (wantReply && channel.Inbound.Count >= Limits.MaxPendingRequests)
        {
            Fail("too many channel requests await a reply");
            return;
        }

        ChannelRequest request = message.Request;
        bool closesOnFailure = IsServer && channel.IsSession && channel.Program == ProgramState.None
            && request is ShellRequest or ExecRequest;
        bool admitted = IsServer ? Admit(channel, request, wantReply) : AdmitFromServer(channel, request);
        if (!admitted)
        {
            Refused(request.RequestType, channel.Id, request switch
            {
                SubsystemRequest subsystem => subsystem.Name,
                EnvRequest env => env.Name,
                _ => null,
            });
            if (wantReply || closesOnFailure)
            {
                channel.Doomed = closesOnFailure;
                channel.Inbound.Enqueue(new InboundRequest(wantReply: wantReply, closesOnFailure: closesOnFailure) { Success = false });
                FlushReplies(channel);
            }

            return;
        }

        bool program = request is ShellRequest or ExecRequest or SubsystemRequest;
        if (wantReply)
        {
            // A forced command is judged by what the client asked for, which `request` still is here.
            channel.Inbound.Enqueue(new InboundRequest(IsServer && program, closesOnFailure: closesOnFailure));
        }

        if (IsServer && program)
        {
            // Without a reply the application cannot report failure, so the channel counts as started.
            channel.Program = wantReply ? ProgramState.Pending : ProgramState.Started;
            if (Policy.ForcedCommand is string forced)
            {
                Host.Raise(new ChannelRequestReceived(channel.Id, new ExecRequest(Codec.Utf8Bytes(forced)), wantReply, request));
                return;
            }
        }

        Host.Raise(new ChannelRequestReceived(channel.Id, request, wantReply));
    }

    private static bool AdmitFromServer(Channel channel, ChannelRequest request) => request switch
    {
        ExitStatusRequest or ExitSignalRequest or XonXoffRequest or EndOfWriteRequest => channel.IsSession,
        _ => false,
    };

    /// <summary>Whether the server's policy and the channel's state admit a request, recording what was granted.</summary>
    private bool Admit(Channel channel, ChannelRequest request, bool wantReply)
    {
        if (!channel.IsSession)
        {
            return false;
        }

        bool idle = channel.Program == ProgramState.None;
        bool running = channel.Program != ProgramState.None;
        switch (request)
        {
            // A forced command replaces what is run but grants nothing by itself.
            case ShellRequest:
                return idle && Policy.AllowShell;
            case ExecRequest exec:
                // A grant of scp is a grant of its two commands, which the server serves itself.
                return idle && (ScpCommand.TryParse(exec.Command.Span) is { } copy && Policy.Scp is { } scp
                    ? scp.Allows(copy) : Policy.AllowExec);
            case SubsystemRequest subsystem:
                return idle && Policy.Subsystems.Contains(subsystem.Name, StringComparer.Ordinal);
            case PtyRequest pty:
                if (!idle || channel.HasPty || !Policy.AllowPty || pty.Terminal.Contains('\0', StringComparison.Ordinal) || !AreValidModes(pty.Modes.Span))
                {
                    return false;
                }

                channel.HasPty = true;
                return true;
            case EnvRequest env:
                return idle && AdmitEnvironment(channel, env);
            case X11Request x11:
                if (!idle || channel.HasX11 || !Policy.AllowX11Forwarding || !IsWellFormed(x11))
                {
                    return false;
                }

                channel.HasX11 = true;
                return true;
            case AuthAgentRequest:
                return Policy.AllowAgentForwarding;
            case WindowChangeRequest:
                return channel.HasPty;
            case SignalRequest signal:
                return running && signal.Signal.Length is > 0 and <= Codec.MaxNameLength;
            case BreakRequest:
                return running;
            case EndOfWriteRequest:
                return true;
            default:
                return false;
        }
    }

    private bool AdmitEnvironment(Channel channel, EnvRequest env)
    {
        int length = env.Name.Length + env.Value.Length;
        if (env.Name.Length == 0
            || env.Name.AsSpan().ContainsAny('=', '\0')
            || env.Value.Contains('\0', StringComparison.Ordinal)
            || channel.EnvironmentCount >= MaxEnvironmentVariables
            || length > MaxEnvironmentLength - channel.EnvironmentLength
            || !PolicyRules.AllowsName(Policy.AcceptEnvironment, env.Name))
        {
            return false;
        }

        channel.EnvironmentCount++;
        channel.EnvironmentLength += length;
        return true;
    }

    private static bool AreValidModes(ReadOnlySpan<byte> modes)
    {
        try
        {
            SshTerminalModes.Parse(modes);
            return true;
        }
        catch (SshProtocolException)
        {
            return false;
        }
    }

    // RFC 4254 §6.3.1: the cookie is hexadecimal. Both strings reach xauth on the server, so nothing else passes.
    private static bool IsWellFormed(X11Request x11) =>
        x11.AuthProtocol.Length is > 0 and <= Codec.MaxNameLength
        && !x11.AuthProtocol.AsSpan().ContainsAnyExcept(AuthProtocolCharacters)
        && x11.AuthCookie.Length is > 0 and <= MaxCookieLength
        && x11.AuthCookie.Length % 2 == 0
        && !x11.AuthCookie.AsSpan().ContainsAnyExcept(HexDigits);
}
