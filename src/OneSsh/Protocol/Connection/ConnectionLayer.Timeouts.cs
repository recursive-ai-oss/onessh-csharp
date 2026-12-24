using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Connection;

// ssh_config(5) ChannelTimeout. How the types are matched is as OpenSSH 10.6 was observed to do it: the first entry that
// matches wins; a session is matched when it opens and again, where something matches, with what it runs; "global" is matched
// by its name alone and covers all channels together.
internal sealed partial class ConnectionLayer
{
    private readonly ImmutableArray<SshChannelTimeout> _timeouts =
        options is SshClientEngineOptions { ChannelTimeouts.IsDefault: false } timed ? timed.ChannelTimeouts : [];

    private TimeSpan _lastTraffic;

    private TimeSpan GlobalTimeout => _timeouts.FirstOrDefault(static t => t.ChannelType == "global")?.Idle ?? default;

    private void Traffic(Channel channel)
    {
        if (!_timeouts.IsEmpty)
        {
            channel.LastActive = _lastTraffic = Host.Now;
        }
    }

    private void StartTimeout(Channel channel)
    {
        if (!_timeouts.IsEmpty)
        {
            Traffic(channel);
            Match(channel, channel.Data switch
            {
                X11OpenData => "x11-connection",
                AuthAgentOpenData => "agent-connection",
                var data => data.ChannelType,
            });
        }
    }

    private void NameSession(Channel channel, ChannelRequest request)
    {
        string? kind = request switch
        {
            ShellRequest => "session:shell",
            ExecRequest => "session:command",
            SubsystemRequest subsystem => "session:subsystem:" + subsystem.Name,
            _ => null,
        };
        if (kind is not null && !_timeouts.IsEmpty)
        {
            Match(channel, kind);
        }
    }

    private void Match(Channel channel, string type)
    {
        if (type != "global" && _timeouts.FirstOrDefault(t => t.ChannelType != "global" && ConfigPatterns.Match(type, t.ChannelType)) is { } found)
        {
            channel.IdleTimeout = found.Idle;
            channel.TimeoutType = type;
        }
    }

    private static bool IsOpen(Channel channel) => channel.State == ChannelState.Open && !channel.CloseSent;

    private TimeSpan? TimeoutDeadline
    {
        get
        {
            if (_timeouts.IsEmpty)
            {
                return null;
            }

            TimeSpan? earliest = null;
            TimeSpan global = GlobalTimeout;
            foreach (Channel channel in _channels.Values.Where(IsOpen))
            {
                if (channel.IdleTimeout > TimeSpan.Zero)
                {
                    Take(TimeLimit.After(channel.LastActive, channel.IdleTimeout));
                }

                if (global > TimeSpan.Zero)
                {
                    Take(TimeLimit.After(_lastTraffic, global));
                }
            }

            return earliest;

            void Take(TimeSpan at) => earliest = earliest is { } other && other <= at ? other : at;
        }
    }

    private void AdvanceTimeouts()
    {
        if (_timeouts.IsEmpty)
        {
            return;
        }

        TimeSpan global = GlobalTimeout;
        bool all = global > TimeSpan.Zero && Host.Now >= TimeLimit.After(_lastTraffic, global);
        foreach (Channel channel in _channels.Values.Where(IsOpen).ToArray())
        {
            bool own = channel.IdleTimeout > TimeSpan.Zero && Host.Now >= TimeLimit.After(channel.LastActive, channel.IdleTimeout);
            if (own || all)
            {
                Host.Raise(own
                    ? new ChannelTimedOut(channel.Id, channel.TimeoutType, channel.IdleTimeout)
                    : new ChannelTimedOut(channel.Id, "global", global));
                CloseChannel(channel.Id);
            }
        }
    }
}
