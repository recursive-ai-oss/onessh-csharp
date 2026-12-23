using System.Net;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Something security relevant on a server.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">Ties the events of one connection together.</param>
/// <param name="RemoteEndPoint">The client's address, when known.</param>
public abstract record SshAuditEvent(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint);

/// <summary>An authentication attempt and its result.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">The connection.</param>
/// <param name="RemoteEndPoint">The client.</param>
/// <param name="UserName">The user name sent.</param>
/// <param name="Method">The method.</param>
/// <param name="KeyFingerprint">The key's fingerprint for public key methods.</param>
/// <param name="Accepted">The result.</param>
public sealed record SshAuthenticationAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, string UserName, string Method, string? KeyFingerprint, bool Accepted)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint)
{
    /// <summary>Why the protocol core refused the attempt before the authenticator saw it, or null.</summary>
    public string? Refusal { get; init; }

    /// <summary>True when the client only asked whether a key would be accepted, which authenticates nobody.</summary>
    public bool IsQuery { get; init; }
}

/// <summary>A principal was granted a policy.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">The connection.</param>
/// <param name="RemoteEndPoint">The client.</param>
/// <param name="Principal">Who.</param>
/// <param name="Policy">What, with the values of its environment variables left out.</param>
public sealed record SshPolicyAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, SshPrincipal Principal, SshSessionPolicy Policy)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint);

/// <summary>Keys were exchanged: once when a connection starts, before authentication, and at every rekey.</summary>
public sealed record SshKeyExchangeAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, SshTransportInfo Transport, bool IsInitial)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint);

/// <summary>A session started or ended.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">The connection.</param>
/// <param name="RemoteEndPoint">The client.</param>
/// <param name="Principal">Who.</param>
/// <param name="Kind">Shell, exec or subsystem.</param>
/// <param name="Detail">The command or subsystem, as sent: a secret put on a command line is recorded with it.</param>
/// <param name="ExitStatus">Null when it starts.</param>
public sealed record SshSessionAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, SshPrincipal Principal, SshSessionKind Kind, string? Detail, int? ExitStatus)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint)
{
    /// <summary>The type of the exception a handler ended with, or null. Its message is not recorded.</summary>
    public string? FailureType { get; init; }

    /// <summary>The signal that ended the program, or null.</summary>
    public string? ExitSignal { get; init; }
}

/// <summary>A process started for a shell or command session by <see cref="SshSessionHandlers.Process"/> started or ended.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">The connection.</param>
/// <param name="RemoteEndPoint">The client.</param>
/// <param name="Principal">Who.</param>
/// <param name="ProcessId">The system's process identifier.</param>
/// <param name="Ended">False when it started.</param>
public sealed record SshProcessAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, SshPrincipal Principal, int ProcessId, bool Ended)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint)
{
    /// <summary>The exit status, or null: at the start, after a signal, and when closing the session ended the process.</summary>
    public uint? ExitStatus { get; init; }

    /// <summary>The signal that ended it, or null.</summary>
    public string? Signal { get; init; }
}

/// <summary>A forwarded connection was opened or closed, or the server started or stopped listening for one.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">The connection.</param>
/// <param name="RemoteEndPoint">The client.</param>
/// <param name="Principal">Who.</param>
/// <param name="ChannelType">The channel or request type.</param>
/// <param name="Target">The destination or listen address.</param>
public sealed record SshForwardAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, SshPrincipal Principal, string ChannelType, string Target)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint)
{
    /// <summary>True when it ended.</summary>
    public bool Closed { get; init; }

    /// <summary>The address the server connected to for a destination that is a host, or null.</summary>
    public string? Address { get; init; }

    /// <summary>Who connected to a listener of the server's, or null.</summary>
    public string? Originator { get; init; }
}

/// <summary>The server refused something: a connection, a connection that ended before authenticating, a channel, a session or a
/// request the policy does not grant.</summary>
/// <param name="Time">When.</param>
/// <param name="ConnectionId">The connection.</param>
/// <param name="RemoteEndPoint">The client.</param>
/// <param name="PrincipalName">Who, when authenticated.</param>
/// <param name="Subject">What was refused, for example <c>connection</c>, <c>channel session</c> or <c>exec</c>.</param>
/// <param name="Reason">Why, in the server's own words.</param>
public sealed record SshRefusalAudit(DateTimeOffset Time, string ConnectionId, EndPoint? RemoteEndPoint, string? PrincipalName, string Subject, string Reason)
    : SshAuditEvent(Time, ConnectionId, RemoteEndPoint)
{
    /// <summary>The destination, path, subsystem or variable name asked for, when there is one. Untrusted text.</summary>
    public string? Target { get; init; }
}

/// <summary>Receives audit events. An exception it throws is ignored. Calls come from connection tasks and must not block.</summary>
public interface ISshAuditSink
{
    /// <summary>Records one event.</summary>
    void Record(SshAuditEvent auditEvent);
}
