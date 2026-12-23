using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Cli;

/// <summary><c>onessh serve</c>: an SSH server for the user who starts it, and for that user alone.</summary>
internal static class ServeCommand
{
    private const int DefaultPort = 2222;

    private const string Help = """
        usage: onessh serve --authorized-keys file [grant ...] [--listen address[:port]] [--host-key file]

        Serves this user's account, and only it, to the keys in the authorized_keys file.
        Listens on 127.0.0.1:2222 unless --listen says otherwise. Nothing is allowed that no grant names.

        grants:
          --shell                   the user's shell
          --exec                    commands (which scp -O needs)
          --pty                     pseudo-terminals
          --scp directory           copy files under this directory with scp -O, needing neither --exec nor an scp program
          --scp-read-only           no uploads to it
          --command text            run this whatever a client asks for
          --permit-open host:port   connections from here for the client (ssh -L, -D, -J); port may be *
          --permit-listen [host:]port   listening here for the client (ssh -R); port may be *
          --gateway-ports           let those listeners be other than loopback
          --accept-env pattern      variables a client may set

        --revoked-keys file refuses the keys and certificates that a key revocation list (or a list of public keys)
        revokes. The server does not start, and no key logs in, while the file is missing or others can write it.
        While it cannot be read or understood, no key logs in.

        "--permit-open", "--permit-listen" and "--accept-env" may be given more than once.

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        string? keys = null;
        string? hostKeyPath = null;
        string? revoked = null;
        var listen = new IPEndPoint(IPAddress.Loopback, DefaultPort);
        var policy = SshSessionPolicy.None;
        string? scpRoot = null;
        bool scpReadOnly = false;
        var open = new List<SshForwardRule>();
        var listeners = new List<SshForwardRule>();
        var environment = new List<string>();

        for (int i = 0; i < args.Count; i++)
        {
            string name = args[i];
            string Value() => ++i < args.Count ? args[i] : throw new UsageException($"{name} needs a value.");
            switch (name)
            {
                case "-h" or "--help":
                    Console.Out.Write(Help);
                    return 0;
                case "--authorized-keys":
                    keys = Path.GetFullPath(Value());
                    break;
                case "--revoked-keys":
                    revoked = revoked is null ? Path.GetFullPath(Value()) : throw new UsageException("--revoked-keys is given once.");
                    break;
                case "--host-key":
                    hostKeyPath = Path.GetFullPath(Value());
                    break;
                case "--listen":
                    listen = Endpoint(Value());
                    break;
                case "--shell":
                    policy = policy with { AllowShell = true };
                    break;
                case "--exec":
                    policy = policy with { AllowExec = true };
                    break;
                case "--pty":
                    policy = policy with { AllowPty = true };
                    break;
                case "--scp":
                    scpRoot = scpRoot is null ? Path.GetFullPath(Value()) : throw new UsageException("--scp is given once.");
                    break;
                case "--scp-read-only":
                    scpReadOnly = true;
                    break;
                case "--command":
                    policy = policy with { ForcedCommand = Value() };
                    break;
                case "--permit-open":
                    open.Add(Rule(Value(), hostRequired: true));
                    break;
                case "--permit-listen":
                    listeners.Add(Rule(Value(), hostRequired: false));
                    break;
                case "--gateway-ports":
                    policy = policy with { AllowGatewayPorts = true };
                    break;
                case "--accept-env":
                    environment.Add(Value());
                    break;
                default:
                    throw new UsageException($"{name} is not an option of serve.");
            }
        }

        if (keys is null)
        {
            throw new UsageException("serve needs --authorized-keys file.");
        }

        if (scpRoot is null)
        {
            if (scpReadOnly)
            {
                throw new UsageException("--scp-read-only goes with --scp directory.");
            }
        }
        else if (OperatingSystem.IsWindows())
        {
            throw new UsageException("--scp is not available on Windows.");
        }
        else if (!Directory.Exists(scpRoot))
        {
            throw new UsageException($"There is no directory {scpRoot} to serve.");
        }
        else
        {
            policy = policy with { Scp = new SshScpGrant(scpRoot) { Read = true, Write = !scpReadOnly } };
        }

        policy = policy with
        {
            LocalForwarding = [.. open],
            RemoteForwarding = [.. listeners],
            AcceptEnvironment = [.. environment],
        };
        if (!policy.AllowShell && !policy.AllowExec && policy.Scp is null && open.Count == 0 && listeners.Count == 0)
        {
            throw new UsageException("Nothing is granted: name --shell, --exec, --scp, --permit-open or --permit-listen.");
        }

        var authenticator = new OwnUser(keys, Environment.UserName);
        authenticator.Check();
        ISshAuthenticator checkedKeys = authenticator;
        if (revoked is not null)
        {
            var list = new TrustedList(revoked, authenticator);
            list.Check();
            checkedKeys = list;
        }

        hostKeyPath ??= DefaultHostKeyPath();
        SshHostKey hostKey = LoadHostKey(hostKeyPath);

        // Without a shell or commands, scp is all a client has: say when it reaches further than copying files.
        if (scpRoot is not null && !policy.AllowShell && !policy.AllowExec)
        {
            if (Under(scpRoot, hostKeyPath))
            {
                Report.Warning($"--scp {scpRoot} lets clients read the server's host key.");
            }

            if (!scpReadOnly && Under(scpRoot, keys))
            {
                Report.Warning($"--scp {scpRoot} lets clients change who may log in ({keys}).");
            }

            if (!scpReadOnly && revoked is not null && Under(scpRoot, revoked))
            {
                Report.Warning($"--scp {scpRoot} lets clients change which keys are revoked ({revoked}).");
            }
        }
        try
        {
            var server = new SshServerSettings
            {
                HostKeys = [hostKey],
                Authenticator = checkedKeys,
                Policy = policy,
                Audit = new AuditLog(),
            };
            if (policy.AllowShell || policy.AllowExec)
            {
                server = server.WithProcesses();
            }

            return await ServeAsync(listen, server, hostKeyPath).ConfigureAwait(false);
        }
        finally
        {
            hostKey.Dispose();
        }
    }

    private static async Task<int> ServeAsync(IPEndPoint listen, SshServerSettings server, string hostKeyPath)
    {
        var stop = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Stop(PosixSignalContext context)
        {
            // Stop in order, so that sessions' processes are hung up.
            context.Cancel = true;
            stop.TrySetResult();
        }

        using PosixSignalRegistration interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
        using PosixSignalRegistration terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
        using PosixSignalRegistration hangup = PosixSignalRegistration.Create(PosixSignal.SIGHUP, Stop);

        await using SshServerListener listener = await SshServer.ListenAsync(listen, server).ConfigureAwait(false);
        Report.Note($"Host key {server.HostKeys[0].PublicKey.Fingerprint} ({hostKeyPath})");
        Report.Note($"Listening on {listener.LocalEndPoint} for {Environment.UserName}");
        await Task.WhenAny(stop.Task, listener.Completion).ConfigureAwait(false);
        if (!stop.Task.IsCompleted)
        {
            await listener.Completion.ConfigureAwait(false);
            return Program.Failed;
        }

        await listener.StopAsync().ConfigureAwait(false);
        return 0;
    }

    private static string DefaultHostKeyPath()
    {
        string? directory = OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } xdg && Path.IsPathFullyQualified(xdg) ? xdg
            : Environment.GetEnvironmentVariable("HOME") is { Length: > 0 } home ? Path.Combine(home, ".config")
            : null;
        return directory is null
            ? throw new UsageException("There is no home directory to keep the host key in; name a file with --host-key.")
            : Path.Combine(directory, "onessh", "ssh_host_ed25519_key");
    }

    // As sshd does: a host key that others can read or replace lets them pass for this server. A missing one is made first.
    private static SshHostKey LoadHostKey(string path)
    {
        if (!File.Exists(path))
        {
            SshHostKey.LoadOrCreate(path).Dispose();
        }

        if (OperatingSystem.IsWindows())
        {
            return SshHostKey.LoadOrCreate(path);
        }

        string? problem = TrustedFile.Problem(
            path, Environment.GetEnvironmentVariable("HOME"), TrustedFile.UserId, out string resolved, secret: true);
        return problem is null ? SshHostKey.LoadOrCreate(resolved) : throw new UnauthorizedAccessException(problem);
    }

    private static bool Under(string root, string path)
    {
        string relative = Path.GetRelativePath(root, path);
        return !Path.IsPathRooted(relative) && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }

    internal static IPEndPoint Endpoint(string text)
    {
        if (text.StartsWith("localhost", StringComparison.Ordinal) && (text.Length == 9 || text[9] == ':'))
        {
            text = "127.0.0.1" + text[9..];
        }

        // A bare address has no port; "[::1]:22" and "127.0.0.1:22" have one.
        if (IPAddress.TryParse(text, out IPAddress? address) && !text.Contains("]:", StringComparison.Ordinal))
        {
            return new IPEndPoint(address, DefaultPort);
        }

        int colon = text.LastIndexOf(':');
        return colon > 0 && IPAddress.TryParse(text.AsSpan(0, colon).Trim("[]"), out address)
            && (address.AddressFamily == AddressFamily.InterNetwork || text[colon - 1] == ']')
                ? new IPEndPoint(address, OptionLines.Port(text[(colon + 1)..], smallest: 0))
                : throw new UsageException($"\"{text}\" is not an address[:port] to listen on.");
    }

    internal static SshForwardRule Rule(string text, bool hostRequired)
    {
        int colon = text.LastIndexOf(':');
        if (text.EndsWith(']') || (colon < 0 && hostRequired))
        {
            throw new UsageException($"\"{text}\" is not host:port.");
        }

        string host = colon < 0 ? "*" : text[..colon];
        if (host is ['[', .., ']'])
        {
            host = host[1..^1];
        }
        else if (host.Contains(':', StringComparison.Ordinal))
        {
            throw new UsageException($"\"{text}\": an IPv6 address goes in brackets.");
        }

        string port = text[(colon + 1)..];
        return host.Length > 0
            ? new SshForwardRule(host, port == "*" ? null : OptionLines.Port(port))
            : throw new UsageException($"\"{text}\" names no host.");
    }

    // The keys of the file, for the one user this process runs as.
    private sealed class OwnUser(string path, string user) : ISshAuthenticator
    {
        private Tuple<string, ISshAuthenticator>? _keys;

        public ImmutableArray<string> Methods => ["publickey"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
            attempt.UserName == user && Problem(out string file) is null
                ? For(file).AuthenticateAsync(attempt, cancellationToken)
                : new(SshAuthenticationResult.Reject);

        // Kept from one attempt to the next, so that all of them share one copy of the file; made anew only when a link leads
        // somewhere else.
        private ISshAuthenticator For(string file)
        {
            Tuple<string, ISshAuthenticator>? keys = Volatile.Read(ref _keys);
            if (keys?.Item1 != file)
            {
                keys = Tuple.Create(file, SshAuthenticators.AuthorizedKeys(file));
                Volatile.Write(ref _keys, keys);
            }

            return keys.Item2;
        }

        public void Check()
        {
            if (Problem(out _) is { } problem)
            {
                throw new UnauthorizedAccessException(problem);
            }
        }

        private string? Problem(out string file) => StrictProblem(path, "authorized_keys file", out file);
    }

    // As sshd's StrictModes: whoever can write a file that decides who logs in, or replace it, decides that.
    private static string? StrictProblem(string path, string what, out string file, long maxBytes = 4 * 1024 * 1024)
    {
        file = path;
        try
        {
            return !File.Exists(path) ? $"There is no {what} {path}."
                : OperatingSystem.IsWindows() ? null
                : TrustedFile.Problem(
                    path, Environment.GetEnvironmentVariable("HOME"), TrustedFile.UserId, out file, maxBytes: maxBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return $"{path} cannot be read: {ex.Message}";
        }
    }

    // The revocation list, held to the same rule: a list that others can empty revokes nothing.
    private sealed class TrustedList(string path, ISshAuthenticator inner) : ISshAuthenticator
    {
        private Tuple<string, ISshAuthenticator>? _list;
        private string? _reported;

        public ImmutableArray<string> Methods => inner.Methods;

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            if (Problem(out string file) is { } problem)
            {
                if (Interlocked.Exchange(ref _reported, problem) != problem)
                {
                    Report.Warning($"no key can log in: {problem}");
                }

                return new(SshAuthenticationResult.Reject);
            }

            _reported = null;
            return For(file).AuthenticateAsync(attempt, cancellationToken);
        }

        public void Check()
        {
            if (Problem(out string file) is { } problem)
            {
                throw new UnauthorizedAccessException(problem);
            }

            // Says at once when the list cannot be used.
            For(file);
        }

        // The list that was checked is the one read; it is made anew only when a link leads somewhere else.
        private ISshAuthenticator For(string file)
        {
            Tuple<string, ISshAuthenticator>? list = Volatile.Read(ref _list);
            if (list?.Item1 != file)
            {
                list = Tuple.Create(file, SshAuthenticators.RevokedKeys(file, inner, why => Report.Warning($"no key can log in: {why}")));
                Volatile.Write(ref _list, list);
            }

            return list.Item2;
        }

        private string? Problem(out string file) => StrictProblem(path, "revocation list", out file, maxBytes: 32 * 1024 * 1024);
    }

    // One line for each event, on standard error. Names and commands are the client's text.
    private sealed class AuditLog : ISshAuditSink
    {
        public void Record(SshAuditEvent auditEvent)
        {
            var line = new StringBuilder();
            line.Append(CultureInfo.InvariantCulture, $"{auditEvent.Time.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ} {auditEvent.ConnectionId} {auditEvent.RemoteEndPoint} ");
            switch (auditEvent)
            {
                // Every connection and rekey has one; the log is about who did what.
                case SshKeyExchangeAudit:
                    return;
                case SshAuthenticationAudit a:
                    line.Append(CultureInfo.InvariantCulture,
                        $"auth {(a.Accepted ? "accepted" : "refused")}{(a.IsQuery ? " query" : "")} user={a.UserName} method={a.Method}");
                    Field(line, "key", a.KeyFingerprint);
                    Field(line, "reason", a.Refusal);
                    break;
                case SshPolicyAudit a:
                    line.Append(CultureInfo.InvariantCulture, $"policy user={a.Principal.Name}");
                    break;
                case SshSessionAudit a:
                    line.Append(CultureInfo.InvariantCulture, $"session {a.Kind} user={a.Principal.Name}");
                    Field(line, "command", a.Detail);
                    Field(line, "status", a.ExitStatus?.ToString(CultureInfo.InvariantCulture));
                    Field(line, "signal", a.ExitSignal);
                    Field(line, "failure", a.FailureType);
                    break;
                case SshProcessAudit a:
                    line.Append(CultureInfo.InvariantCulture, $"process {(a.Ended ? "ended" : "started")} user={a.Principal.Name} pid={a.ProcessId}");
                    Field(line, "status", a.ExitStatus?.ToString(CultureInfo.InvariantCulture));
                    Field(line, "signal", a.Signal);
                    break;
                case SshForwardAudit a:
                    line.Append(CultureInfo.InvariantCulture,
                        $"forward {(a.Closed ? "closed" : "opened")} user={a.Principal.Name} type={a.ChannelType} target={a.Target}");
                    Field(line, "address", a.Address);
                    break;
                case SshRefusalAudit a:
                    line.Append(CultureInfo.InvariantCulture, $"refused {a.Subject} reason={a.Reason}");
                    Field(line, "user", a.PrincipalName);
                    Field(line, "target", a.Target);
                    break;
                default:
                    line.Append(auditEvent.GetType().Name);
                    break;
            }

            Report.Note(line.ToString());
        }

        private static void Field(StringBuilder line, string name, string? value)
        {
            if (value is not null)
            {
                line.Append(CultureInfo.InvariantCulture, $" {name}={value}");
            }
        }
    }
}
