using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Net;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Scp;
using RecursiveAI.OneSsh.Terminal;
using RecursiveAI.OneSsh.Terminal.Unix;

namespace RecursiveAI.OneSsh.Server;

/// <summary>What a handler is to be started with.</summary>
internal sealed record SessionStart(
    SshSessionKind Kind,
    SshSessionHandler Handler,
    ReadOnlyMemory<byte>? Command,
    ReadOnlyMemory<byte>? OriginalCommand,
    string? Subsystem);

/// <summary>The reply to a channel request and, when it starts the program, what to start. <see cref="Refusal"/> is set when the
/// server itself says no to a shell, command or subsystem.</summary>
internal readonly record struct RequestOutcome(bool Success, SessionStart? Start = null, string? Refusal = null);

/// <summary>
/// One session channel: collects the environment and terminal asked for, decides what the one shell, exec or subsystem request
/// starts, and hands later window changes and signals to the running handler. The protocol core has already refused what the policy
/// does not grant.
/// </summary>
internal sealed class ServerSession(SshServerSettings settings, SshSessionPolicy policy)
{
    // A client may send env requests without end; these bound what one session keeps.
    private const int MaxVariables = 128;
    private const int MaxVariableCharacters = 32 * 1024;

    private readonly Dictionary<string, string> _environment = new(StringComparer.Ordinal);
    private int _environmentCharacters;
    private bool _started;

    public PtyRequest? Terminal { get; private set; }

    public SshSessionContext? Context { get; set; }

    /// <summary>True once a shell, command or subsystem was started on the channel.</summary>
    public bool IsStarted => _started;

    /// <summary>True for a shell, exec or subsystem request.</summary>
    public static bool IsStart(ChannelRequest request) => request is ShellRequest or ExecRequest or SubsystemRequest;

    /// <summary>Decides one request. <paramref name="replaced"/> is what the client asked for when the core put a forced command in
    /// its place.</summary>
    public RequestOutcome Handle(ChannelRequest request, ChannelRequest? replaced)
    {
        switch (request)
        {
            case EnvRequest env:
                return new(!_started && AddVariable(env.Name, env.Value));
            case PtyRequest pty:
                if (_started || Terminal is not null)
                {
                    return new(false);
                }

                Terminal = pty with { Columns = Side(pty.Columns), Rows = Side(pty.Rows) };
                return new(true);
            case WindowChangeRequest size:
                if (Terminal is null)
                {
                    return new(false);
                }

                size = size with { Columns = Side(size.Columns), Rows = Side(size.Rows) };
                Terminal = Terminal with { Columns = size.Columns, Rows = size.Rows, WidthPixels = size.WidthPixels, HeightPixels = size.HeightPixels };
                Notify(context => context.OnWindowChanged(size));
                return new(true);
            case SignalRequest signal:
                Notify(context => context.OnSignal(signal.Signal));
                return new(Context is not null);
            case BreakRequest:
                Notify(context => context.OnSignal("BREAK"));
                return new(Context is not null);
            default:
                return IsStart(request) ? Start(request, replaced) : new(false);
        }
    }

    private static uint Side(uint characters) => Math.Min(characters, SshTerminalSize.MaxSide);

    /// <summary>How the system compares variable names: without regard to case on Windows, where a client's
    /// <c>ssh_original_command</c> would otherwise stand in for the server's.</summary>
    internal StringComparer EnvironmentNames { get; init; } = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private const string AgentVariable = "SSH_AUTH_SOCK";

    // Names only the server writes: a client that set one itself could pass for another address or command.
    private static readonly string[] ServerNames = ["SSH_ORIGINAL_COMMAND", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"];

    /// <summary>The variables, for a connection whose addresses are not known.</summary>
    public ImmutableDictionary<string, string> Environment(ReadOnlyMemory<byte>? originalCommand) => Environment(originalCommand, null, null, null, null, out _);

    /// <summary>The variables the handler sees: the client's accepted ones, then the policy's, which win, then the server's own.
    /// <paramref name="clientNames"/> are the ones whose value is the client's.</summary>
    public ImmutableDictionary<string, string> Environment(
        ReadOnlyMemory<byte>? originalCommand, EndPoint? client, EndPoint? server, string? agentSocket,
        (string Display, string AuthorityFile)? x11, out ImmutableHashSet<string> clientNames)
    {
        var result = ImmutableDictionary.CreateBuilder<string, string>(EnvironmentNames);
        foreach ((string name, string value) in _environment)
        {
            result[name] = value;
        }

        foreach (string name in ServerNames)
        {
            result.Remove(name);
        }

        result.Remove(AgentVariable);
        result.Remove("DISPLAY");
        result.Remove("XAUTHORITY");
        var fromClient = result.Keys.ToHashSet(EnvironmentNames);
        foreach ((string name, string value) in policy.Environment)
        {
            result[name] = value;
            fromClient.Remove(name);
        }

        // These are the server's to say, also when the policy names them.
        foreach (string name in ServerNames)
        {
            result.Remove(name);
        }

        if (agentSocket is not null)
        {
            result[AgentVariable] = agentSocket;
        }

        if (x11 is { } display)
        {
            result["DISPLAY"] = display.Display;
            result["XAUTHORITY"] = display.AuthorityFile;
        }

        if (client is IPEndPoint from && server is IPEndPoint to)
        {
            string source = Text(from.Address) + " " + from.Port.ToString(CultureInfo.InvariantCulture);
            string port = to.Port.ToString(CultureInfo.InvariantCulture);
            result["SSH_CLIENT"] = source + " " + port;
            result["SSH_CONNECTION"] = source + " " + Text(to.Address) + " " + port;
        }

        // The exact bytes are on the context; the variable is set only if they are text.
        if (originalCommand is { } bytes)
        {
            try
            {
                string text = StrictText.Decode(bytes.Span);
                if (!text.Contains('\0'))
                {
                    result["SSH_ORIGINAL_COMMAND"] = text;
                }
            }
            catch (ArgumentException)
            {
            }
        }

        clientNames = fromClient.ToImmutableHashSet(EnvironmentNames);
        return result.ToImmutable();
    }

    private static string Text(IPAddress address) => (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();

    private bool AddVariable(string name, string value)
    {
        if (name.Length == 0 || name.Contains('=') || name.Contains('\0') || value.Contains('\0'))
        {
            return false;
        }

        int size = _environmentCharacters + name.Length + value.Length;
        if (_environment.TryGetValue(name, out string? old))
        {
            size -= name.Length + old.Length;
        }
        else if (_environment.Count >= MaxVariables)
        {
            return false;
        }

        if (size > MaxVariableCharacters)
        {
            return false;
        }

        _environment[name] = value;
        _environmentCharacters = size;
        return true;
    }

    private RequestOutcome Start(ChannelRequest request, ChannelRequest? replaced)
    {
        // A forced command replaces what was asked for and grants nothing by itself. The grant that let the request this far may be
        // for something narrower than running commands: one subsystem, or scp. A forced scp command stays with the built-in server,
        // which needs only its own grant.
        if (policy.ForcedCommand is { } replacement && !policy.AllowExec && !policy.AllowShell && !IsBuiltInScp(replacement))
        {
            return new(false, Refusal: "a forced command needs a grant to run commands (AllowExec or AllowShell)");
        }

        // RFC 4254 §6.5: only one of shell, exec and subsystem can succeed on a channel.
        if (_started)
        {
            return new(false, Refusal: "the session is already running something");
        }

        SessionStart? start;
        byte[]? command = policy.ForcedCommand is { } text ? StrictText.Encode(text) : (request as ExecRequest)?.Command.ToArray();
        ScpCommand? copy = policy.Scp is null || command is null ? null : ScpCommand.TryParse(command);
        if (copy is not null)
        {
            // Also as a forced command, the built-in server is what serves it: it is the one confined to the root.
            start = policy.Scp!.Allows(copy) && ConfinedDirectory.IsSupported
                ? new(SshSessionKind.Exec, ScpServer.Handler(copy, policy.Scp), command, Original(request, replaced), null)
                : null;
        }
        else if (policy.ForcedCommand is { } forced)
        {
            // The forced command runs whatever was asked, through the exec handler.
            start = settings.Exec is { } handler
                ? new(SshSessionKind.Exec, handler, StrictText.Encode(forced), Original(request, replaced), null)
                : null;
        }
        else
        {
            start = request switch
            {
                ShellRequest when settings.Shell is { } shell => new(SshSessionKind.Shell, shell, null, null, null),
                ExecRequest exec when settings.Exec is { } run => new(SshSessionKind.Exec, run, exec.Command.ToArray(), null, null),
                SubsystemRequest subsystem when settings.Subsystems.TryGetValue(subsystem.Name, out SshSessionHandler? serve) =>
                    new(SshSessionKind.Subsystem, serve, null, null, subsystem.Name),
                _ => null,
            };
        }

        if (start is null)
        {
            return new(false, Refusal: "no handler serves it");
        }

        return new(true, start);
    }

    private bool IsBuiltInScp(string command) => policy.Scp is not null && ScpCommand.TryParse(StrictText.Encode(command)) is not null;

    // What a forced command replaced, for SSH_ORIGINAL_COMMAND.
    private ReadOnlyMemory<byte>? Original(ChannelRequest request, ChannelRequest? replaced) => policy.ForcedCommand is null
        ? null
        : (replaced ?? request) switch
        {
            ExecRequest exec => (ReadOnlyMemory<byte>?)exec.Command.ToArray(),
            SubsystemRequest subsystem => (ReadOnlyMemory<byte>?)StrictText.Encode(subsystem.Name),
            _ => null,
        };

    /// <summary>Marks the one start this channel has as used.</summary>
    public void Started() => _started = true;

    // A handler's fault in an event subscriber must not end the connection.
    private void Notify(Action<SshSessionContext> raise)
    {
        if (Context is { } context)
        {
            try
            {
                raise(context);
            }
            catch (Exception)
            {
            }
        }
    }
}
