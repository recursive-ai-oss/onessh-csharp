using System.Collections.Immutable;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A command and what to set up around it, for <see cref="SshConnection.ExecuteAsync(SshCommand, CancellationToken)"/>.</summary>
public sealed record SshCommand
{
    /// <summary>A command given as text, sent as UTF-8 exactly as given: nothing is quoted or trimmed, and the server's shell
    /// usually interprets it.</summary>
    public SshCommand(string command)
        : this(Codec.Utf8Bytes(command))
    {
    }

    /// <summary>A command given as bytes, sent as they are. Do not change them until the session has started.</summary>
    public SshCommand(ReadOnlyMemory<byte> command) => Command = command;

    /// <summary>The bytes sent.</summary>
    public ReadOnlyMemory<byte> Command { get; }

    /// <summary>A pseudo-terminal to run the command on, or null (default) for plain streams. With a terminal, standard error
    /// arrives on standard output. A server that refuses it raises <see cref="SshRequestRefusedException"/>.</summary>
    public PtyRequest? Terminal { get; init; }

    /// <summary>Variables requested before the command starts, copied when set; names are case-sensitive. A server may refuse any of them (OpenSSH accepts only those in
    /// <c>AcceptEnv</c>); refusals are reported in <see cref="SshSession.RefusedEnvironment"/> and never fail the session.</summary>
    public IReadOnlyDictionary<string, string> Environment
    {
        get;
        init => field = value.ToImmutableDictionary(StringComparer.Ordinal);
    } = ImmutableDictionary<string, string>.Empty;

    /// <summary>Null (default): standard error is lossless, and leaving it unread eventually stalls standard output, because both
    /// share the channel window. A number of bytes: standard error is credited to the window as it arrives, at most this many
    /// unread bytes are kept, the rest is dropped and <see cref="SshSession.IsStandardErrorTruncated"/> becomes true.</summary>
    public int? StandardErrorBufferLimit { get; init; }

    /// <summary>The ssh-agent to lend to this command (<c>ssh -A</c>): the path of its Unix socket, or on Windows also of its
    /// named pipe (<c>\\.\pipe\name</c>). Null (default): <see cref="SshClientSettings.ForwardAgentSocket"/>. While the
    /// connection lasts and such a session is open, anyone who controls the server can use every key in the agent to sign, though
    /// not read them. A connection forwards one agent. A refusal shows in <see cref="SshSession.IsAgentForwarded"/>.</summary>
    public string? ForwardAgentSocket { get; init; }

    /// <summary>The X display lent to this command (<c>ssh -Y</c>). Null (default): the connection's
    /// <see cref="SshClientSettings.X11"/>. A program on the server that reaches the display can read what is typed; see
    /// <see cref="SshX11Forwarding"/>.</summary>
    public SshX11Forwarding? X11 { get; init; }

    // A copy runs no program that could use a display, and scp(1) lends none.
    internal bool CopiesFiles { get; init; }
}
