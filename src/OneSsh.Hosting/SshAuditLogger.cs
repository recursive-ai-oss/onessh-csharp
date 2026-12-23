using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Hosting;

/// <summary>Writes audit events to an <see cref="ILogger"/> as structured entries.</summary>
/// <remarks>
/// <para>Levels: accepted logins, sessions and forwards are Information; rejected logins, refusals and handlers that failed are
/// Warning or Error; public key queries, the <c>none</c> method, policy grants and processes are Debug.</para>
/// <para>Passwords, keys and session data are not part of audit events, and command lines, which often carry secrets, are left out
/// unless <see cref="LogCommands"/> is set. Every name that came from a client has control, format and line separator characters,
/// quotes and backslashes escaped and is cut at 512 characters, so it cannot forge or flood a log.</para>
/// </remarks>
public sealed class SshAuditLogger : ISshAuditSink
{
    /// <summary>The category the hosted service logs audit events under.</summary>
    public const string Category = "RecursiveAI.OneSsh.Audit";

    private const int MaxValueLength = 512;

    private readonly ILogger _logger;
    private readonly ISshAuditSink? _next;

    /// <summary>Creates the sink.</summary>
    /// <param name="logger">Where entries go.</param>
    /// <param name="next">A sink that also gets every event, as it arrived.</param>
    public SshAuditLogger(ILogger logger, ISshAuditSink? next = null)
    {
        ArgumentNullException.ThrowIfNull(logger);
        _logger = logger;
        _next = next;
    }

    /// <summary>Whether entries for commands carry the command line. Default false: a command line can hold a password.</summary>
    public bool LogCommands { get; init; }

    /// <inheritdoc/>
    public void Record(SshAuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        try
        {
            Write(auditEvent);
        }
        finally
        {
            _next?.Record(auditEvent);
        }
    }

    private void Write(SshAuditEvent auditEvent)
    {
        string id = auditEvent.ConnectionId;
        string remote = Clean(auditEvent.RemoteEndPoint?.ToString());
        switch (auditEvent)
        {
            case SshAuthenticationAudit a:
                LogLevel level = a.IsQuery || a.Method == "none" ? LogLevel.Debug : a.Accepted ? LogLevel.Information : LogLevel.Warning;
                LogEntry.Write(_logger, level, new EventId(1, "Authentication"),
                    "Authentication {Outcome} for \"{User}\" by \"{Method}\" from {RemoteEndPoint}, key {KeyFingerprint}, query {IsQuery}: {Refusal} [{ConnectionId}]",
                    a.Accepted ? "accepted" : "rejected", Clean(a.UserName), Clean(a.Method), remote, a.KeyFingerprint, a.IsQuery, Clean(a.Refusal), id);
                break;
            case SshKeyExchangeAudit k:
                SshNegotiatedAlgorithms n = k.Transport.Algorithms;
                LogEntry.Write(_logger, LogLevel.Debug, new EventId(7, "KeyExchange"),
                    "Keys exchanged with \"{Peer}\" from {RemoteEndPoint}: {KeyExchange}, host key {HostKey}, ciphers {CipherIn} in and {CipherOut} out, MACs {MacIn} and {MacOut}, compression {CompressionIn} and {CompressionOut}, strict {Strict}, first {IsInitial} [{ConnectionId}]",
                    Clean(k.Transport.PeerIdentification), remote, n.KeyExchange, n.HostKey, n.CipherClientToServer, n.CipherServerToClient,
                    n.MacClientToServer, n.MacServerToClient, n.CompressionClientToServer, n.CompressionServerToClient, n.StrictKeyExchange,
                    k.IsInitial, id);
                break;
            case SshPolicyAudit p:
                LogEntry.Write(_logger, LogLevel.Debug, new EventId(2, "Policy"),
                    "Policy granted to \"{Principal}\" from {RemoteEndPoint}: shell {Shell}, exec {Exec}, pty {Pty}, forced command {ForcedCommand}, subsystems {Subsystems}, local forwards {LocalForwards}, remote forwards {RemoteForwards}, agent {Agent}, X11 {X11} [{ConnectionId}]",
                    Clean(p.Principal.Name), remote, p.Policy.AllowShell, p.Policy.AllowExec, p.Policy.AllowPty, p.Policy.ForcedCommand is not null,
                    Clean(string.Join(',', p.Policy.Subsystems)), p.Policy.LocalForwarding.Length + p.Policy.LocalStreamForwarding.Length,
                    p.Policy.RemoteForwarding.Length + p.Policy.RemoteStreamForwarding.Length, p.Policy.AllowAgentForwarding,
                    p.Policy.AllowX11Forwarding, id);
                break;
            case SshSessionAudit s:
                // A subsystem's name says what ran; anything else in Detail is a command line.
                string detail = s.Kind == SshSessionKind.Subsystem || LogCommands || s.Detail is null ? Clean(s.Detail) : "(not logged)";
                LogEntry.Write(_logger, s.FailureType is null ? LogLevel.Information : LogLevel.Error, new EventId(3, "Session"),
                    "Session {Kind} {Stage} for \"{Principal}\" from {RemoteEndPoint}: \"{Detail}\", exit status {ExitStatus}, signal {ExitSignal}, failure {FailureType} [{ConnectionId}]",
                    s.Kind, s.ExitStatus is null ? "started" : "ended", Clean(s.Principal.Name), remote, detail, s.ExitStatus,
                    Clean(s.ExitSignal), s.FailureType, id);
                break;
            case SshProcessAudit p:
                LogEntry.Write(_logger, LogLevel.Debug, new EventId(4, "Process"),
                    "Process {ProcessId} {Stage} for \"{Principal}\" from {RemoteEndPoint}, exit status {ExitStatus}, signal {Signal} [{ConnectionId}]",
                    p.ProcessId, p.Ended ? "ended" : "started", Clean(p.Principal.Name), remote, p.ExitStatus, Clean(p.Signal), id);
                break;
            case SshForwardAudit f:
                LogEntry.Write(_logger, LogLevel.Information, new EventId(5, "Forward"),
                    "Forward \"{ChannelType}\" {Stage} for \"{Principal}\" from {RemoteEndPoint} to \"{Target}\", address \"{Address}\", originator \"{Originator}\" [{ConnectionId}]",
                    Clean(f.ChannelType), f.Closed ? "closed" : "opened", Clean(f.Principal.Name), remote, Clean(f.Target),
                    Clean(f.Address), Clean(f.Originator), id);
                break;
            case SshRefusalAudit r:
                LogEntry.Write(_logger, LogLevel.Warning, new EventId(6, "Refusal"),
                    "Refused \"{Subject}\" for \"{Principal}\" from {RemoteEndPoint}: \"{Reason}\", target \"{Target}\" [{ConnectionId}]",
                    Clean(r.Subject), Clean(r.PrincipalName), remote, Clean(r.Reason), Clean(r.Target), id);
                break;
            default:
                // Its text is not known to be safe, so only its type is named.
                LogEntry.Write(_logger, LogLevel.Information, new EventId(0, "Other"), "Audit event {Event} from {RemoteEndPoint} [{ConnectionId}]",
                    auditEvent.GetType().Name, remote, id);
                break;
        }
    }

    internal static string Clean(string? value)
    {
        if (value is null)
        {
            return "";
        }

        var result = new StringBuilder();
        foreach (Rune rune in value.EnumerateRunes())
        {
            if (result.Length >= MaxValueLength)
            {
                result.Append("...");
                break;
            }

            if (rune.Value is '"' or '\\')
            {
                result.Append('\\').Append((char)rune.Value);
            }
            else if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                result.Append(CultureInfo.InvariantCulture, $"\\u{{{rune.Value:X}}}");
            }
            else
            {
                result.Append(rune.ToString());
            }
        }

        return result.ToString();
    }
}
