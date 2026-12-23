using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>An algorithm a row pins: the category is one of <c>kex</c>, <c>hostkey</c>, <c>cipher</c>, <c>mac</c>, <c>compression</c>.</summary>
internal sealed record Pin(string Category, string Name);

/// <summary>What a peer's client is asked to do against our server.</summary>
internal sealed class ClientJob
{
    public required string Work { get; init; }

    public required Lab Lab { get; init; }

    public required int Port { get; init; }

    /// <summary>exec, shell, subsystem, local, remote, dynamic, unix-local, unix-remote, upload, download.</summary>
    public required string Operation { get; set; }

    public string[] Arguments { get; set; } = [];

    public string Key { get; set; } = "client_ed25519";

    public bool Certificate { get; set; }

    /// <summary>An agent that holds the key to log in with, for the agent login row.</summary>
    public string? LoginAgent { get; set; }

    /// <summary>publickey, password, keyboard-interactive, gssapi-with-mic, agent, pkcs11 or hostbased.</summary>
    public string Auth { get; set; } = "publickey";

    /// <summary>The key type whose fingerprint the client pins.</summary>
    public string HostKey { get; set; } = "ed25519";

    public bool WrongHostKey { get; set; }

    public bool HostCertificate { get; set; }

    public Pin? Pin { get; set; }

    public bool Rekey { get; set; }

    public string? Agent { get; set; }

    public bool X11 { get; set; }

    public bool Jump { get; set; }

    public bool UpdateHostKeys { get; set; }

    /// <summary>Further client options, as <c>Name=value</c>.</summary>
    public string[] Extra { get; set; } = [];
}

/// <summary>How a peer's server is to be set up for one row.</summary>
internal sealed class ServerJob
{
    public required string Work { get; init; }

    public required Lab Lab { get; init; }

    public required int Port { get; init; }

    public string[] HostKeys { get; set; } = ["ed25519"];

    /// <summary>The server's authorized_keys file, when it is not the lab's. OpenSSH only.</summary>
    public string? AuthorizedKeys { get; init; }

    public bool HostCertificate { get; set; }

    public Pin? Pin { get; set; }

    public bool Rekey { get; set; }

    public bool Kerberos { get; set; }

    /// <summary>The server is to trust the host key <c>client_host</c> of <see cref="Lab.ClientHost"/>.</summary>
    public bool HostBased { get; set; }

    /// <summary>Further server settings, as <c>Name=value</c>.</summary>
    public string[] Extra { get; set; } = [];
}

/// <summary>
/// One other implementation, run as a program. A method that cannot do what a row asks throws
/// <see cref="NotApplicableException"/> with the reason.
/// </summary>
internal abstract class Peer(string name)
{
    public string Name { get; } = name;

    /// <summary>The type of the host and client keys the rows use unless they are about another: ECDSA for a peer older than Ed25519.</summary>
    public virtual string PrimaryKey => "ed25519";

    /// <summary>True for a peer that makes and takes RSA signatures with SHA-1 only.</summary>
    public virtual bool Sha1RsaOnly => false;

    /// <summary>Makes a DSA key, which the system's tools no longer can.</summary>
    public virtual void MakeDsaKey(Lab lab, string name) => throw new NotApplicableException($"{Name} makes no DSA key here");

    public virtual bool HasClient => true;

    public virtual bool HasServer => true;

    /// <summary>What the program says it is.</summary>
    public abstract Task<string> VersionAsync(CancellationToken cancellationToken);

    /// <summary>Why this peer has nothing to test for a feature in a direction, or null when it has.</summary>
    public abstract string? Lacks(string direction, string feature);

    public virtual Command Client(ClientJob job) => throw new NotApplicableException($"{Name} has no client here");

    public virtual Command Server(ServerJob job) => throw new NotApplicableException($"{Name} has no server here");

    protected static async Task<string> FirstLineAsync(Command command, CancellationToken cancellationToken)
    {
        await using Child child = Child.Start(command);
        Output output = await child.FinishAsync(null, cancellationToken).ConfigureAwait(false);
        string text = output.Text + output.Stderr;
        return text.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? "unknown";
    }

    protected static string Forward(ClientJob job) => job.Arguments[0];

    /// <summary>The peers found under a directory, laid out as the scripts in tools/peers leave them.</summary>
    public static List<Peer> Find(string root)
    {
        var peers = new List<Peer>();
        foreach (string version in (string[])["10.6p2", "9.9p2", "8.9p1", "7.4p1"])
        {
            string directory = Path.Combine(root, "openssh-" + version);
            if (File.Exists(Path.Combine(directory, "sbin", "sshd")))
            {
                peers.Add(new OpenSshPeer("openssh-" + version, directory, version));
            }
        }

        foreach (string name in (string[])["dropbear", "dropbear-2019.78"])
        {
            if (File.Exists(Path.Combine(root, name, "sbin", "dropbear")))
            {
                peers.Add(new DropbearPeer(name, Path.Combine(root, name)));
            }
        }

        if (File.Exists(Path.Combine(root, "putty", "bin", "plink")))
        {
            peers.Add(new PuttyPeer(Path.Combine(root, "putty")));
        }

        foreach (string driver in (string[])["go", "russh", "asyncssh"])
        {
            string program = Path.Combine(root, driver, "peer");
            if (File.Exists(program))
            {
                peers.Add(new DriverPeer(driver, program, []));
            }
        }

        string libssh = Path.Combine(root, "libssh");
        if (File.Exists(Path.Combine(libssh, "peer")))
        {
            peers.Add(new LibsshPeer(libssh));
        }

        // SSH.NET is this program run with "sshnet" first, so that it is a process of its own like the others.
        string self = System.Environment.ProcessPath!;
        string[] prefix = Path.GetFileNameWithoutExtension(self) == "dotnet" ? [typeof(Peer).Assembly.Location, "sshnet"] : ["sshnet"];
        peers.Add(new DriverPeer("sshnet", self, prefix));
        return peers;
    }
}

internal sealed class OpenSshPeer(string name, string root, string version) : Peer(name)
{
    private readonly bool _old = version.StartsWith('7');

    private string Bin(string program) => Path.Combine(root, "bin", program);

    public override void MakeDsaKey(Lab lab, string name)
    {
        if (!File.Exists(lab.KeyPath(name)))
        {
            Lab.Run(Bin("ssh-keygen"), "-q", "-t", "dsa", "-N", "", "-C", name + "-interop-test-key", "-f", lab.KeyPath(name));
        }
    }

    public override Task<string> VersionAsync(CancellationToken cancellationToken) =>
        FirstLineAsync(new Command(Bin("ssh"), "-V"), cancellationToken);

    // ssh says so when an option was left out of its build.
    private bool HasGssapi()
    {
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Bin("ssh"))
        {
            ArgumentList = { "-G", "-F", "/dev/null", "-o", "GSSAPIAuthentication=yes", "localhost" },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        string errors = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return !(errors + output.Result).Contains("Unsupported option", StringComparison.OrdinalIgnoreCase);
    }

    public override string? Lacks(string direction, string feature) => feature switch
    {
        "password" or "keyboard-interactive" when direction == "client" => "sshd run without root cannot check passwords",
        // Its release notes: no Unix-socket forwarding without privilege separation, which an unprivileged sshd cannot have.
        "unix-local" or "unix-remote" when direction == "client" && version.StartsWith("7.4", StringComparison.Ordinal) =>
            "sshd 7.4 run without root refuses Unix-socket forwarding",
        "gssapi-with-mic" when !HasGssapi() => "this OpenSSH was built without GSSAPI (tools/peers/kerberos.sh builds one with it)",
        _ => null,
    };

    private static string? Option(Pin? pin) => pin?.Category switch
    {
        "kex" => "KexAlgorithms",
        "hostkey" => "HostKeyAlgorithms",
        "cipher" => "Ciphers",
        "mac" => "MACs",
        _ => null,
    };

    public override Command Server(ServerJob job)
    {
        Lab lab = job.Lab;
        var config = new List<string>
        {
            $"Port {job.Port}",
            "ListenAddress 127.0.0.1",
            $"AuthorizedKeysFile {job.AuthorizedKeys ?? lab.AuthorizedKeys}",
            $"TrustedUserCAKeys {lab.PublicPath("ca")}",
            $"PidFile {Path.Combine(job.Work, "sshd.pid")}",
            "StrictModes no",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            $"Subsystem echo {Lab.Tool("cat")}",
            "LogLevel DEBUG1",
            "X11Forwarding yes",
            "Compression yes",
            "PermitTunnel no",
        };
        if (_old)
        {
            // 7.4 otherwise insists on a privilege separation account, which only root makes use of.
            config.Add("UsePrivilegeSeparation no");
        }

        foreach (string type in job.HostKeys)
        {
            config.Add($"HostKey {lab.KeyPath("host_" + type)}");
        }

        // The first of a repeated keyword counts, so these stand before anything a row pins.
        config.AddRange(job.Extra.Select(static o => o.Replace('=', ' ')));

        if (job.HostBased)
        {
            config.AddRange(["HostbasedAuthentication yes", "HostbasedUsesNameFromPacketOnly yes", "IgnoreRhosts yes", "IgnoreUserKnownHosts yes"]);
        }

        if (job.Kerberos)
        {
            config.AddRange(["GSSAPIAuthentication yes", "GSSAPIStrictAcceptorCheck no"]);
        }

        if (job.HostCertificate)
        {
            config.Add($"HostCertificate {lab.KeyPath("host_certified")}-cert.pub");
        }

        // Observed: sshd 7.4 told HostKeyAlgorithms rsa-sha2-256 or -512 offers no host key at all. Our side still pins the name.
        bool offersNothing = version.StartsWith("7.4", StringComparison.Ordinal) && job.Pin is { Category: "hostkey" } pin
            && pin.Name.StartsWith("rsa-sha2-", StringComparison.Ordinal);
        if (!offersNothing && Option(job.Pin) is { } option)
        {
            config.Add($"{option} {job.Pin!.Name}");
        }

        if (job.Rekey)
        {
            config.Add("RekeyLimit 1M");
        }

        string path = Path.Combine(job.Work, "sshd_config");
        File.WriteAllLines(path, config);
        var sshd = new Command(Path.Combine(root, "sbin", "sshd"), "-D", "-e", "-f", path);
        return job.HostBased
            ? Lab.Overlay(sshd, job.Work, Path.Combine(root, "etc"), ("shosts.equiv", Lab.ClientHost + "\n"),
                ("ssh_known_hosts", $"{Lab.ClientHost} {lab.PublicLine("client_host")}\n"))
            : sshd;
    }

    /// <summary>Options shared by ssh and scp: nothing of the user's own files.</summary>
    private static List<string> Options(ClientJob job)
    {
        Lab lab = job.Lab;
        string known = Path.Combine(job.Work, "known_hosts");
        if (!File.Exists(known))
        {
            string host = $"[{Host(job)}]:{job.Port}";
            File.WriteAllText(known, job.HostCertificate
                ? $"@cert-authority {host} {lab.PublicLine("ca")}\n"
                : $"{host} {lab.PublicLine(job.WrongHostKey ? "wrong" : "host_" + job.HostKey)}\n");
        }

        var options = new List<string>
        {
            "-F", "/dev/null", "-i", lab.KeyPath(job.Key), "-o", $"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=" + (job.Agent ?? "none"), "-o", "StrictHostKeyChecking=yes",
        };
        if (job.Certificate)
        {
            options.AddRange(["-o", $"CertificateFile={lab.KeyPath(job.Key)}-cert.pub"]);
        }

        if (job.Auth is "agent" or "pkcs11" or "hostbased")
        {
            // No key file: the identity comes from the agent, the token or ssh-keysign.
            options.RemoveRange(2, 2);
            options[options.IndexOf("IdentitiesOnly=yes")] = "IdentitiesOnly=no";
            options.AddRange(["-o", "PreferredAuthentications=" + (job.Auth == "hostbased" ? "hostbased" : "publickey")]);
        }

        if (job.Auth is "publickey" or "agent" or "hostbased")
        {
            options.AddRange(["-o", "BatchMode=yes"]);
        }

        if (job.Auth == "agent")
        {
            options[options.FindIndex(o => o.StartsWith("IdentityAgent=", StringComparison.Ordinal))] = "IdentityAgent=" + job.LoginAgent;
        }
        else if (job.Auth == "pkcs11")
        {
            options.AddRange(["-o", "PKCS11Provider=" + Token.Module, "-o", "NumberOfPasswordPrompts=1"]);
        }
        else if (job.Auth == "hostbased")
        {
            options.AddRange(["-o", "HostbasedAuthentication=yes", "-o", "PubkeyAuthentication=no"]);
        }
        else if (job.Auth != "publickey")
        {
            if (job.Auth == "gssapi-with-mic")
            {
                options.AddRange(["-o", "GSSAPIAuthentication=yes", "-o", "AddressFamily=inet"]);
            }

            options.AddRange(["-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-o", "PreferredAuthentications=" + job.Auth]);
        }

        if (Option(job.Pin) is { } option)
        {
            options.AddRange(["-o", $"{option}={job.Pin!.Name}"]);
        }

        if (job.Pin?.Category == "compression")
        {
            options.Add("-C");
        }

        if (job.Rekey)
        {
            options.AddRange(["-o", "RekeyLimit=1M"]);
        }

        if (job.UpdateHostKeys)
        {
            options.AddRange(["-o", "UpdateHostKeys=yes"]);
        }

        foreach (string extra in job.Extra)
        {
            options.AddRange(["-o", extra]);
        }

        return options;
    }

    private static string Host(ClientJob job) => job.Auth == "gssapi-with-mic" ? "localhost" : "127.0.0.1";

    public override Command Client(ClientJob job)
    {
        List<string> options = Options(job);
        string target = job.Lab.User + "@" + Host(job);
        Command command;
        if (job.Operation is "upload" or "download")
        {
            command = new Command(Bin("scp"), "-S", Bin("ssh"), "-P", $"{job.Port}");
            if (!version.StartsWith('7') && !version.StartsWith("8.", StringComparison.Ordinal) || version == "8.9p1")
            {
                command.Add("-O");
            }

            command.Add([.. options]);
            string remote = target + ":" + job.Arguments[job.Operation == "upload" ? 1 : 0];
            command.Add(job.Operation == "upload" ? [job.Arguments[0], remote] : [remote, job.Arguments[1]]);
        }
        else
        {
            command = new Command(Bin("ssh"), "-v", "-p", $"{job.Port}");
            command.Add([.. options]);
            if (job.Jump)
            {
                // The jump host is our server again. A ProxyCommand carries the same options to it; ssh -J would not.
                string through = string.Join(' ', options.Select(o => $"'{o}'"));
                command.Add("-o", $"ProxyCommand='{Bin("ssh")}' {through} -p {job.Port} -W %h:%p {target}");
            }

            if (job.Agent is not null)
            {
                command.Add("-A");
                command.Environment["SSH_AUTH_SOCK"] = job.Agent;
            }

            if (job.X11)
            {
                command.Add("-Y");
            }

            switch (job.Operation)
            {
                case "exec":
                    command.Add(target, job.Arguments[0]);
                    break;
                case "shell":
                    command.Add("-tt", target);
                    break;
                case "subsystem":
                    command.Add("-s", target, job.Arguments[0]);
                    break;
                case "local" or "unix-local":
                    command.Add("-N", "-o", "ExitOnForwardFailure=yes", "-L", Forward(job), target);
                    break;
                case "remote" or "unix-remote":
                    command.Add("-N", "-o", "ExitOnForwardFailure=yes", "-R", Forward(job), target);
                    break;
                case "dynamic":
                    command.Add("-N", "-o", "ExitOnForwardFailure=yes", "-D", Forward(job), target);
                    break;
                default:
                    throw new NotApplicableException($"no operation {job.Operation}");
            }
        }

        if (job.Auth == "hostbased")
        {
            // ssh-keysign reads the host key and the switch from the installation's configuration, whatever -F says.
            command = Lab.Overlay(command, job.Work, Path.Combine(root, "etc"), ("ssh_config", "Host *\n  EnableSSHKeysign yes\n"),
                ("ssh_host_ed25519_key", File.ReadAllText(job.Lab.KeyPath("client_host"))));
        }

        if (job.Auth is not ("publickey" or "agent" or "hostbased"))
        {
            // OpenSSH 7.4 asks SSH_ASKPASS only with a DISPLAY and no terminal; later releases take SSH_ASKPASS_REQUIRE.
            command.Environment["SSH_ASKPASS"] = job.Auth == "pkcs11" ? Token.AskPass(job.Lab, job.Work) : job.Lab.AskPass;
            command.Environment["SSH_ASKPASS_REQUIRE"] = "force";
            command.Environment.TryAdd("DISPLAY", System.Environment.GetEnvironmentVariable("DISPLAY") ?? "none");
        }

        return command;
    }
}

internal sealed class DropbearPeer(string name, string root) : Peer(name)
{
    // 2019.78 has no Ed25519, and its server has no option for where authorized_keys is.
    private readonly bool _old = name.EndsWith("-2019.78", StringComparison.Ordinal);

    public override string PrimaryKey => _old ? "ecdsa256" : "ed25519";

    public override bool Sha1RsaOnly => _old;

    public override void MakeDsaKey(Lab lab, string name)
    {
        string path = lab.KeyPath(name) + ".dropbear";
        if (!File.Exists(path))
        {
            Lab.Run(Program("dropbearkey"), "-t", "dss", "-f", path);

            // The driver pins the key by the public line, which dropbearkey prints.
            var print = new System.Diagnostics.ProcessStartInfo(Program("dropbearkey"), ["-y", "-f", path]) { RedirectStandardOutput = true };
            using System.Diagnostics.Process printing = System.Diagnostics.Process.Start(print)!;
            File.WriteAllText(lab.PublicPath(name), printing.StandardOutput.ReadToEnd().Split('\n').First(static l => l.StartsWith("ssh-dss ", StringComparison.Ordinal)) + "\n");
            printing.WaitForExit();
        }
    }

    private string Program(string name) => Path.Combine(root, name == "dropbear" ? "sbin" : "bin", name);

    public override Task<string> VersionAsync(CancellationToken cancellationToken) =>
        FirstLineAsync(new Command(Program("dbclient"), "-V"), cancellationToken);

    public override string? Lacks(string direction, string feature) => feature switch
    {
        "subsystem" when direction == "client" => "the Dropbear server has no subsystem but an external sftp server",
        "subsystem" => "dbclient cannot request a subsystem",
        "certificate" or "cert-host" => "Dropbear has no certificates",
        "password" or "keyboard-interactive" when direction == "client" => "Dropbear run without root cannot check passwords",
        "keyboard-interactive" => "dbclient answers keyboard-interactive only from a terminal",
        "unix-local" or "unix-remote" when direction == "server" => "dbclient does not forward Unix sockets",
        // Observed with OpenSSH's client too: "unknown channel type" for one direction, a failed request for the other.
        "unix-local" or "unix-remote" when _old => "Dropbear 2019.78 does not forward Unix sockets",
        "dynamic" when direction == "server" => "dbclient has no -D",
        // Observed with OpenSSH's client too: "X11 forwarding request failed".
        "x11" when direction == "client" => "the Dropbear server built with default options refuses X11 forwarding",
        "x11" when direction == "server" => "dbclient has no X11 forwarding",
        "rotation" => "Dropbear does not announce or learn host keys",
        _ => null,
    };

    private string Convert(Lab lab, string key)
    {
        string path = lab.KeyPath(key) + ".dropbear";
        if (!File.Exists(path))
        {
            string source = lab.KeyPath(key);
            if (_old)
            {
                // Its converter reads the PEM formats only.
                File.Copy(source, path + ".pem", overwrite: true);
                File.SetUnixFileMode(path + ".pem", UnixFileMode.UserRead | UnixFileMode.UserWrite);
                Lab.Run(Lab.SshKeygen, "-q", "-p", "-m", "PEM", "-P", "", "-N", "", "-f", source = path + ".pem");
            }

            Lab.Run(Program("dropbearconvert"), "openssh", "dropbear", source, path);
        }

        return path;
    }

    public override Command Server(ServerJob job)
    {
        string directory = Path.Combine(job.Work, "authorized");
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.Copy(job.Lab.AuthorizedKeys, Path.Combine(directory, "authorized_keys"), overwrite: true);
        var command = new Command(Program("dropbear"), "-F", "-E", "-s", "-p", $"127.0.0.1:{job.Port}",
            "-P", Path.Combine(job.Work, "dropbear.pid"));
        if (!_old)
        {
            command.Add("-D", directory);
        }

        foreach (string type in job.HostKeys)
        {
            command.Add("-r", Convert(job.Lab, "host_" + type));
        }

        return _old ? Overlay(command, job, Path.Combine(directory, "authorized_keys")) : command;
    }

    // The old server reads ~/.ssh/authorized_keys of the account and nothing else. It gets a home directory of its own in a
    // mount namespace (bubblewrap): the real one is not there to be read. In that namespace only our own group exists, so the
    // group "tty", to which it hands a terminal, is given our number.
    private static Command Overlay(Command command, ServerJob job, string authorized)
    {
        string[] account = Lab.Run("getent", "passwd", job.Lab.User).Trim().Split(':');
        string groups = Path.Combine(job.Work, "group");
        File.WriteAllLines(groups, File.ReadAllLines("/etc/group")
            .Select(line => line.StartsWith("tty:", StringComparison.Ordinal) ? $"tty:x:{account[3]}:" : line));
        var wrapped = new Command(Lab.Tool("bwrap"), "--die-with-parent", "--dev-bind", "/", "/", "--tmpfs", account[5],
            "--ro-bind", authorized, Path.Combine(account[5], ".ssh", "authorized_keys"), "--ro-bind", groups, "/etc/group", command.Program);
        return wrapped.Add([.. command.Arguments]);
    }

    public override Command Client(ClientJob job)
    {
        if (job.Operation is "upload" or "download")
        {
            throw new NotApplicableException("Dropbear's scp takes no identity or port for dbclient");
        }

        string target = job.Lab.User + "@127.0.0.1";
        var command = new Command(Program("dbclient"), "-p", $"{job.Port}");
        if (job.Auth == "agent")
        {
            command.Environment["SSH_AUTH_SOCK"] = job.LoginAgent;
        }
        else
        {
            command.Add("-i", Convert(job.Lab, job.Key));
        }


        // dbclient keeps known hosts under HOME. The unknown-host row leaves that file empty and gives no -y.
        command.Environment["HOME"] = job.Work;
        // Without -y dbclient asks on the terminal and waits; BatchMode makes it end instead.
        command.Add(job.WrongHostKey ? ["-o", "BatchMode=yes"] : ["-y"]);

        if (job.Auth == "password")
        {
            command.Environment["DROPBEAR_PASSWORD"] = Lab.Password;
        }

        if (job.Pin?.Category == "cipher")
        {
            command.Add("-c", job.Pin.Name);
        }

        if (job.Pin?.Category == "mac")
        {
            command.Add("-m", job.Pin.Name);
        }

        if (job.Agent is not null)
        {
            command.Add("-A");
            command.Environment["SSH_AUTH_SOCK"] = job.Agent;
        }

        if (job.Jump)
        {
            // dbclient's own syntax for hops: the first is logged in to, and forwards to the second.
            return command.Add($"{target}/{job.Port},{target}/{job.Port}", job.Arguments[0]);
        }

        return job.Operation switch
        {
            "exec" => command.Add(target, job.Arguments[0]),
            "shell" => InTerminal(command.Add("-t", target)),
            "local" => command.Add("-N", "-L", Forward(job), target),
            "remote" => command.Add("-N", "-R", Forward(job), target),
            _ => throw new NotApplicableException($"no operation {job.Operation}"),
        };
    }

    // dbclient asks for a terminal only when it has one itself, so script(1) lends it one.
    private static Command InTerminal(Command command)
    {
        string line = string.Join(' ', command.Arguments.Prepend(command.Program).Select(a => $"'{a}'"));
        command.Program = "script";
        command.Arguments.Clear();
        return command.Add("-q", "-f", "-e", "-c", line, "/dev/null");
    }
}

internal sealed class PuttyPeer(string root) : Peer("putty")
{
    public override bool HasServer => false;

    private string Program(string name) => Path.Combine(root, "bin", name);

    public override Task<string> VersionAsync(CancellationToken cancellationToken) =>
        FirstLineAsync(new Command(Program("plink"), "-V"), cancellationToken);

    public override string? Lacks(string direction, string feature) => feature switch
    {
        "unix-local" or "unix-remote" => "plink does not forward Unix sockets",
        "keyboard-interactive" => "plink answers keyboard-interactive only from a terminal",
        "jump" => "plink has no jump host option that reuses the command line",
        "rotation" => "PuTTY does not learn announced host keys",
        _ => null,
    };

    public override Command Client(ClientJob job)
    {
        Lab lab = job.Lab;
        string key = lab.KeyPath(job.Key) + ".ppk";
        if (!File.Exists(key))
        {
            Lab.Run(Program("puttygen"), lab.KeyPath(job.Key), "-O", "private", "-o", key);
        }

        string hostKey = lab.Fingerprint(job.WrongHostKey ? "wrong" : "host_" + job.HostKey);
        var options = new List<string> { "-P", $"{job.Port}", "-batch", "-noagent", "-i", key, "-hostkey", hostKey };
        if (job.HostCertificate)
        {
            throw new NotApplicableException("plink reads host certificate authorities only from its saved settings");
        }

        if (job.Certificate)
        {
            options.AddRange(["-cert", lab.KeyPath(job.Key) + "-cert.pub"]);
        }

        if (job.Auth == "agent")
        {
            options.RemoveRange(3, 3);
            options.Insert(3, "-agent");
        }

        if (job.Auth == "password")
        {
            options.RemoveRange(4, 2);
            options.AddRange(["-pw", Lab.Password]);
        }

        string target = lab.User + "@127.0.0.1";
        Command command;
        if (job.Operation is "upload" or "download")
        {
            command = new Command(Program("pscp"), "-scp");
            command.Add([.. options]);
            string remote = target + ":" + job.Arguments[job.Operation == "upload" ? 1 : 0];
            command.Add(job.Operation == "upload" ? [job.Arguments[0], remote] : [remote, job.Arguments[1]]);
        }
        else
        {
            command = new Command(Program("plink"), "-ssh", "-v");
            command.Add([.. options]);
            if (job.Pin?.Category == "compression")
            {
                command.Add("-C");
            }

            if (job.LoginAgent is not null)
            {
                command.Environment["SSH_AUTH_SOCK"] = job.LoginAgent;
            }

            if (job.Agent is not null)
            {
                command.Arguments.Remove("-noagent");
                command.Add("-A");
                command.Environment["SSH_AUTH_SOCK"] = job.Agent;
            }

            if (job.X11)
            {
                command.Add("-X");
            }

            _ = job.Operation switch
            {
                "exec" => command.Add(target, job.Arguments[0]),
                "shell" => command.Add("-t", target),
                "subsystem" => command.Add("-s", target, job.Arguments[0]),
                "local" => command.Add("-N", "-L", Forward(job), target),
                "remote" => command.Add("-N", "-R", Forward(job), target),
                "dynamic" => command.Add("-N", "-D", Forward(job), target),
                _ => throw new NotApplicableException($"no operation {job.Operation}"),
            };
        }

        command.Environment["HOME"] = job.Work;
        return command;
    }
}

/// <summary>The programs written for this driver over a library, which share a command line (tools/peers/go/main.go).</summary>
internal class DriverPeer(string name, string program, string[] prefix) : Peer(name)
{
    public override bool HasServer => Name != "sshnet";

    public override Task<string> VersionAsync(CancellationToken cancellationToken) =>
        FirstLineAsync(new Command(program, [.. prefix, "version"]), cancellationToken);

    public override string? Lacks(string direction, string feature) => (Name, feature) switch
    {
        ("go", "compression") => "golang.org/x/crypto/ssh has no compression",
        ("go", "x11") => "golang.org/x/crypto/ssh has no X11 forwarding",
        ("go", "dynamic") => "golang.org/x/crypto/ssh has no SOCKS proxy; its channels are the ones the local forwarding row uses",
        ("go", "scp-upload" or "scp-download") => "golang.org/x/crypto/ssh has no scp",
        ("go", "rotation") => "golang.org/x/crypto/ssh does not announce or learn host keys",
        ("asyncssh", "rotation") => "asyncssh does not announce or learn host keys",
        ("asyncssh", "scp-upload" or "scp-download") when direction == "client" => null,
        ("russh", "x11" or "scp-upload" or "scp-download" or "rotation" or "dynamic" or "cert-host") => "the russh driver does not do this",
        ("sshnet", "subsystem") => "SSH.NET exposes no subsystem but SFTP",
        ("sshnet", "unix-local" or "unix-remote") => "SSH.NET does not forward Unix sockets",
        ("sshnet", "agent") => "SSH.NET has no agent forwarding",
        ("sshnet", "x11") => "SSH.NET has no X11 forwarding",
        ("sshnet", "jump") => "the SSH.NET driver does not chain connections",
        ("sshnet", "cert-host") => "the SSH.NET driver pins keys only",
        ("sshnet", "rotation") => "SSH.NET does not learn announced host keys",
        _ => null,
    };

    /// <summary>The algorithm flags, on both sides, so that one off by default in the library can still be chosen.</summary>
    private static void Algorithm(Command command, Pin? pin)
    {
        if (pin is { Category: "compression" })
        {
            command.Add("-compress");
        }
        else if (pin is not null)
        {
            command.Add("-" + (pin.Category == "hostkey" ? "hostkeyalg" : pin.Category), pin.Name);
        }
    }

    public override Command Server(ServerJob job)
    {
        var command = new Command(program, [.. prefix, "server", "-listen", $"127.0.0.1:{job.Port}",
            "-authorized", job.Lab.CopyAuthorizedKeys(job.Work), "-userca", job.Lab.PublicPath("ca"), "-password", Lab.Password]);
        foreach (string type in job.HostKeys)
        {
            command.Add("-hostkey-file", job.Lab.KeyPath("host_" + type));
        }

        Algorithm(command, job.Pin);
        if (job.Rekey)
        {
            command.Add("-rekey", "1048576");
        }

        return command;
    }

    public override Command Client(ClientJob job)
    {
        Lab lab = job.Lab;
        var command = new Command(program, [.. prefix, "client", "-addr", $"127.0.0.1:{job.Port}", "-user", lab.User, "-auth", job.Auth]);
        if (job.Auth == "publickey")
        {
            command.Add("-key", lab.KeyPath(job.Key));
        }
        else if (job.Auth == "agent")
        {
            command.Add("-agent", job.LoginAgent!);
        }
        else
        {
            command.Add("-password", Lab.Password);
        }

        string pinned = lab.Fingerprint(job.WrongHostKey ? "wrong" : "host_" + job.HostKey);
        command.Add("-hostkey", pinned);
        if (job.HostCertificate)
        {
            command.Add("-hostca", lab.PublicPath("ca"));
        }

        if (job.Certificate)
        {
            command.Add("-cert", lab.KeyPath(job.Key) + "-cert.pub");
        }

        Algorithm(command, job.Pin);
        if (job.Rekey)
        {
            command.Add("-rekey", "1048576");
        }

        if (job.Agent is not null)
        {
            command.Add("-agent", job.Agent);
        }

        if (job.X11)
        {
            command.Add("-x11");
        }

        if (job.Jump)
        {
            command.Add("-jump", $"127.0.0.1:{job.Port}", "-jumphostkey", pinned);
        }

        return command.Add([job.Operation, .. job.Arguments]);
    }
}

/// <summary>libssh: our driver as the client (tools/peers/libssh/driver.c), the library's example server as the server.</summary>
internal sealed class LibsshPeer(string root) : DriverPeer("libssh", Path.Combine(root, "peer"), [])
{
    public override string? Lacks(string direction, string feature) => feature switch
    {
        "agent" or "x11" or "jump" or "rotation" or "scp-upload" or "scp-download" or "cert-host" => "the libssh driver does not do this",
        "dynamic" => "libssh has no SOCKS proxy; its channels are the ones the local forwarding row uses",
        "subsystem" or "local" or "remote" or "unix-local" or "unix-remote" or "certificate" or "keyboard-interactive"
            when direction == "client" => "libssh's example server does not serve this",
        // Observed: "We're not connected to an OpenSSH server!"
        "unix-local" => "libssh's client opens Unix-socket forwards only to a server whose identification says OpenSSH",
        "unix-remote" => "the libssh driver does not listen on a Unix socket of the server",
        _ => null,
    };

    public override Command Server(ServerJob job)
    {
        var command = new Command(Path.Combine(root, "bin", "ssh_server_fork"), "-v", "-p", $"{job.Port}", "-a", job.Lab.CopyAuthorizedKeys(job.Work),
            "-u", job.Lab.User, "-P", Lab.Password);
        // The example takes no algorithm options: it offers what the library offers.
        if (job.Rekey)
        {
            throw new NotApplicableException("libssh's example server takes no rekey limit");
        }

        foreach (string type in job.HostKeys)
        {
            command.Add("-k", job.Lab.KeyPath("host_" + type));
        }

        return command.Add("127.0.0.1");
    }
}
