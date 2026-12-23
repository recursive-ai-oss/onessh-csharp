using System.Collections.Immutable;
using System.Net;
using RecursiveAI.OneSsh.Algorithms;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Whose a configuration file is, which decides what it may say.</summary>
public enum SshConfigScope
{
    /// <summary>A user's file: relative <c>Include</c> paths are under <c>~/.ssh</c>, and <c>~</c> is allowed in them.</summary>
    User,

    /// <summary>The system's file: relative <c>Include</c> paths are under <see cref="SshConfigRequest.SystemConfigDirectory"/>,
    /// and <c>~</c> is refused in them.</summary>
    System,
}

/// <summary>A configuration file to read.</summary>
/// <param name="Path">The file.</param>
/// <param name="Scope">Whose it is.</param>
public sealed record SshConfigFile(string Path, SshConfigScope Scope = SshConfigScope.User)
{
    /// <summary>On Unix, refuse the file unless it belongs to this user or root and nobody else may write it. Default true for a
    /// user's file and false for the system's, as ssh does for its default files; ssh does not check a file named with
    /// <c>-F</c>. Included files are always checked.</summary>
    public bool CheckPermissions { get; init; } = Scope == SshConfigScope.User;

    /// <summary>Fail when the file does not exist. Default false.</summary>
    public bool Required { get; init; }
}

/// <summary>What the session will run, for <c>Match sessiontype</c>.</summary>
public enum SshConfigSessionType
{
    /// <summary>A shell.</summary>
    Shell,

    /// <summary>A command.</summary>
    Exec,

    /// <summary>A subsystem.</summary>
    Subsystem,

    /// <summary>No session, only forwarding.</summary>
    None,
}

/// <summary>A command from <c>Match exec</c> that decides whether a block applies.</summary>
/// <param name="Command">The command line with its tokens expanded, for the user's shell.</param>
/// <param name="File">The file that asks for it.</param>
/// <param name="Line">The line.</param>
public sealed record SshConfigCommand(string Command, string File, int Line);

/// <summary>Everything resolution depends on. Nothing else is read from the environment, and no connection is opened.</summary>
public sealed record SshConfigRequest
{
    /// <summary>The host as the caller named it, without brackets. It may come from an untrusted address, so a name with
    /// characters a shell acts on is refused.</summary>
    public required string Host { get; init; }

    /// <summary>The user named with the destination; it wins over the files. Refused like <see cref="Host"/>.</summary>
    public string? UserName { get; init; }

    /// <summary>The port named with the destination; it wins over the files.</summary>
    public int? Port { get; init; }

    /// <summary>The files, in the order they are read: normally the user's and then the system's. The first value obtained for a
    /// keyword is used. Only these files and the ones they include are read. Default none.</summary>
    public ImmutableArray<SshConfigFile> Files { get; init; } = [];

    /// <summary>Configuration lines that apply before the files, as <c>ssh -o</c> does: <c>Keyword=value</c> or
    /// <c>Keyword value</c>. The first value obtained for a keyword wins, so these win over the files. They apply to
    /// <see cref="Host"/> only; <c>Host</c>, <c>Match</c> and <c>Include</c> are not allowed. Default none.</summary>
    public ImmutableArray<string> Options { get; init; } = [];

    /// <summary>The local user's name: the default user, <c>%u</c> and <c>Match localuser</c>.</summary>
    public required string LocalUserName { get; init; }

    /// <summary>The local user's home directory: <c>~</c> and <c>%d</c>.</summary>
    public required string HomeDirectory { get; init; }

    /// <summary>The local user's numeric id, for <c>%i</c>. A file that needs it when it is null is an error.</summary>
    public string? LocalUserId { get; init; }

    /// <summary>The local host's name with its domain, for <c>%l</c>, <c>%L</c> and <c>%C</c>. A file that needs it when it is
    /// null is an error.</summary>
    public string? LocalHostName { get; init; }

    /// <summary>The directory of the system's configuration and known hosts files. Default <c>/etc/ssh</c>.</summary>
    public string SystemConfigDirectory { get; init; } = "/etc/ssh";

    /// <summary>Looks up an environment variable for <c>${NAME}</c>; null means unset, which is an error where a file uses it.
    /// Default: every variable is unset.</summary>
    public Func<string, string?>? Environment { get; init; }

    /// <summary>Looks up another user's home directory for <c>~name</c>. Default: only <see cref="LocalUserName"/> is
    /// known.</summary>
    public Func<string, string?>? UserHomeDirectory { get; init; }

    /// <summary>The command or subsystem that will run, for <c>Match command</c>. Default none.</summary>
    public string? Command { get; init; }

    /// <summary>The kind of session, for <c>Match sessiontype</c>. Default: the file's <c>SessionType</c>, else a command when
    /// <see cref="Command"/> is set and a shell otherwise.</summary>
    public SshConfigSessionType? SessionType { get; init; }

    /// <summary>A tag named by the caller (<c>ssh -P</c>); it wins over <c>Tag</c>.</summary>
    public string? Tag { get; init; }

    /// <summary>What <c>Match version</c> is compared with. Default <c>OpenSSH_</c> and
    /// <see cref="SshAlgorithms.TrackedOpenSshRelease"/>, so that files written for ssh resolve the same way.</summary>
    public string Version { get; init; } = "OpenSSH_" + SshAlgorithms.TrackedOpenSshRelease;

    /// <summary>The addresses of the active local interfaces, for <c>Match localnetwork</c>. A file that needs them when they are
    /// null is an error.</summary>
    public ImmutableArray<IPAddress>? LocalAddresses { get; init; }

    /// <summary>Decides a <c>Match exec</c>: true when the command succeeded. Resolution runs nothing by itself; a file that
    /// reaches <c>Match exec</c> when this is null is an error. <see cref="SshConfig.RunShellCommandAsync"/> behaves as ssh
    /// does.</summary>
    public Func<SshConfigCommand, CancellationToken, ValueTask<bool>>? RunMatchCommand { get; init; }

    /// <summary>Looks a host name up for <c>CanonicalizeHostname</c>: the name the resolver reports for it, which is the target
    /// of its CNAME records when it has them, or null when it does not resolve. A name may end in a dot. Resolution looks
    /// nothing up by itself; a file that canonicalizes when this is null is an error.
    /// <see cref="SshConfig.LookupHostNameAsync"/> asks the system's resolver.</summary>
    public Func<string, CancellationToken, ValueTask<string?>>? LookupHostName { get; init; }

    /// <summary>The sets that <c>+</c>, <c>-</c> and <c>^</c> change and that apply when a file names no algorithms. Default
    /// <see cref="SshAlgorithms.Default"/> for a client.</summary>
    public SshAlgorithmPreferences Algorithms { get; init; } = SshAlgorithms.Default(SshRole.Client);
}
