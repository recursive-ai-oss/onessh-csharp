using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>
/// One cell of the matrix. The direction names our side: <c>client</c> is our client against the peer's server, <c>server</c> the
/// peer's client against our server. The kind is <c>feature</c>, <c>auth</c> or an algorithm category.
/// </summary>
internal sealed record Row(Peer Peer, string Direction, string Kind, string Name)
{
    public string Id => $"{Peer.Name}/{Direction}/{Kind}/{Name}";

    /// <summary>A short name of its own for the row's files, stable whatever the filter: socket paths under it must stay short.</summary>
    public string Directory => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Id)), 0, 4);

    private static readonly string[] Features =
    [
        "exec", "shell", "subsystem", "local", "remote", "dynamic", "unix-local", "unix-remote", "agent", "x11", "jump", "cert-host",
        "rotation", "scp-upload", "scp-download", "rekey", "refuse-wrongkey", "refuse-unknownhost", "refuse-command", "refuse-shell",
    ];

    private static readonly string[] Logins =
        ["publickey-ed25519", "publickey-rsa", "publickey-ecdsa256", "password", "keyboard-interactive", "certificate", "gssapi-with-mic",
        "ssh-agent", "pkcs11", "hostbased"];

    /// <summary>Every implemented algorithm once with every peer in each direction, and every feature with the default set.</summary>
    public static IEnumerable<Row> All(IReadOnlyList<Peer> peers)
    {
        foreach (Peer peer in peers)
        {
            foreach (string direction in (string[])["client", "server"])
            {
                if (direction == "client" ? !peer.HasServer : !peer.HasClient)
                {
                    continue;
                }

                foreach (string feature in Features)
                {
                    yield return new Row(peer, direction, "feature", feature);
                }

                foreach (string login in Logins)
                {
                    yield return new Row(peer, direction, "auth", login);
                }

                foreach (Row device in Devices.Rows(peer, direction))
                {
                    yield return device;
                }

                SshRole role = direction == "client" ? SshRole.Client : SshRole.Server;
                SshAlgorithmPreferences set = SshAlgorithms.Available(SshAlgorithms.Legacy(role));
                foreach ((string kind, IEnumerable<string> names) in new (string, IEnumerable<string>)[]
                {
                    ("kex", set.KeyExchange),
                    ("hostkey", set.HostKey.Where(n => !n.Contains("-cert-", StringComparison.Ordinal))),
                    ("cipher", set.Ciphers),
                    ("mac", set.Macs),
                    ("compression", ["zlib@openssh.com", "zlib"]),
                })
                {
                    foreach (string name in names)
                    {
                        yield return new Row(peer, direction, kind, name);
                    }
                }
            }
        }
    }
}

/// <summary>Runs one row. Returning means it passed.</summary>
internal sealed class Scenario(Row row, Lab lab, string work, CancellationToken cancellationToken) : IAsyncDisposable
{
    private const string Echo = "echo";

    // The realm samba.sh and the tests' KDC make.
    private static readonly string Realm = Environment.GetEnvironmentVariable("INTEROP_REALM") ?? "ONESSH.TEST";

    private bool Kerberos => row is { Kind: "auth", Name: "gssapi-with-mic" };

    /// <summary>The greetings of the row's connection, for the result line.</summary>
    public Handshake? Handshake => _relay?.Handshake;

    /// <summary>What the peer's program said, for the reason of a failure.</summary>
    public string PeerLog => _serverProcess?.Log
        ?? _clientLog + string.Concat(_audit.Events.Select(Described));

    private Relay? _relay;
    private Child? _serverProcess;
    private string _clientLog = "";
    private readonly Audit _audit = new();
    private SshCredential[] _loaded = [];

    private string Feature => row.Kind == "feature" ? row.Name : "exec";

    private Pin? Pin => row.Kind is "feature" or "auth" ? null : new Pin(row.Kind, row.Name);

    private string HostKeyType => row is { Kind: "hostkey" }
        ? row.Name switch
        {
            "ssh-ed25519" => "ed25519",
            "ecdsa-sha2-nistp256" => "ecdsa256",
            "ecdsa-sha2-nistp384" => "ecdsa384",
            "ecdsa-sha2-nistp521" => "ecdsa521",
            "rsa-sha2-256" or "rsa-sha2-512" or "ssh-rsa" => "rsa",
            "ssh-dss" => throw new NotApplicableException("DSA host keys run in the device rows"),
            _ => throw new NotApplicableException("needs a security key device"),
        }
        : "ed25519";

    private static void Require(bool condition, string otherwise)
    {
        if (!condition)
        {
            throw new RowFailedException(otherwise);
        }
    }

    // What our server recorded, briefly: a failed row of the server direction has only the client's words otherwise.
    private static string Described(SshAuditEvent e) => "\nour server: " + e switch
    {
        SshAuthenticationAudit a => $"auth {a.Method} accepted={a.Accepted} {a.Refusal}",
        SshRefusalAudit r => $"refused {r.Subject}: {r.Reason}",
        SshSessionAudit s => $"session {s.Kind} exit={s.ExitStatus} {s.FailureType}",
        _ => e.GetType().Name,
    };

    private SshAlgorithmPreferences Algorithms(SshRole role)
    {
        if (Pin is not { } pin)
        {
            return LegacyRsa ? SshAlgorithms.Default(role).Add("ssh-rsa") : SshAlgorithms.Default(role);
        }

        // A peer without strict key exchange would otherwise lose ChaCha20-Poly1305 and the CBC encrypt-then-MAC modes to the
        // Terrapin protection, and the row is about whether the algorithm itself works.
        SshAlgorithmPreferences set = SshAlgorithms.Legacy(role) with { AllowTerrapinVulnerableModes = true };
        ImmutableArray<string> one = [pin.Name];
        bool ctr = SshAlgorithms.IsAvailable("aes128-ctr");
        return pin.Category switch
        {
            "kex" => set with { KeyExchange = one },
            "hostkey" => set with { HostKey = one },

            // A CBC cipher with an encrypt-then-MAC code needs strict key exchange, which old peers lack.
            "cipher" => set with { Ciphers = one, Macs = pin.Name.EndsWith("-cbc", StringComparison.Ordinal) ? ["hmac-sha2-256"] : set.Macs },
            "mac" => set with { Macs = one, Ciphers = [ctr ? "aes128-ctr" : "aes128-cbc"] },
            _ => set with { Compression = one },
        };
    }

    // A login with an RSA key against a peer that knows only SHA-1 takes the opt-in, on either side.
    private bool LegacyRsa => row.Peer.Sha1RsaOnly && row is { Kind: "auth", Name: "publickey-rsa" or "pkcs11" };

    // Without the opt-in the login fails, and the error says what to set.
    private async Task RequireOptInNamedAsync(SshClientSettings settings)
    {
        try
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(
                settings with { Algorithms = SshAlgorithms.Default(SshRole.Client) }, cancellationToken).ConfigureAwait(false);
        }
        catch (SshAuthenticationException e) when (e.Message.Contains("SshAlgorithms.Default(SshRole.Client).Add(\"ssh-rsa\")", StringComparison.Ordinal))
        {
            return;
        }

        throw new RowFailedException("connected without the ssh-rsa opt-in");
    }

    private SshLimits Limits => Feature == "rekey" ? SshLimits.Default with { RekeyAfterBytes = 1 << 20 } : SshLimits.Default;

    public Task RunAsync()
    {
        if (row.Kind == "device")
        {
            return Devices.RunAsync(row, lab, work, cancellationToken);
        }

        string feature = row.Kind == "auth" ? row.Name : Feature;
        string? lacks = feature switch
        {
            "gssapi-with-mic" when row.Peer is not OpenSshPeer => "the driver runs Kerberos logins against OpenSSH only",
            "hostbased" when row.Peer is not OpenSshPeer => "the driver sets host-based login up with OpenSSH only",
            "hostbased" when !File.Exists(Lab.Tool("bwrap")) => "host-based login needs bubblewrap, to give OpenSSH a configuration directory",
            "pkcs11" when !Token.Available => "this run has no SoftHSM (ONESSH_SOFTHSM, SOFTHSM2_CONF)",
            "pkcs11" when row.Direction == "server" && row.Peer is not OpenSshPeer => "the driver logs in from a token with OpenSSH's client only",
            "ssh-agent" when row.Direction == "server" && row.Peer.Name is "russh" or "libssh" or "sshnet" => "the driver does not log in from an agent",
            _ => row.Peer.Lacks(row.Direction, row.Kind == "compression" ? "compression" : feature),
        };
        if (lacks is not null)
        {
            throw new NotApplicableException(lacks);
        }

        if (feature == "x11" && (Environment.GetEnvironmentVariable("DISPLAY") is null || !File.Exists(Lab.Tool("xdpyinfo"))))
        {
            throw new NotApplicableException("this run has no X display or no xdpyinfo");
        }

        if (Kerberos && (Environment.GetEnvironmentVariable("KRB5CCNAME") is null || Environment.GetEnvironmentVariable("KRB5_KTNAME") is null))
        {
            throw new NotApplicableException("this run has no Kerberos realm (tools/peers/samba.sh)");
        }

        return row.Direction == "client" ? ClientAsync() : ServerAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_relay is not null)
        {
            await _relay.DisposeAsync().ConfigureAwait(false);
        }

        if (_serverProcess is not null)
        {
            await _serverProcess.DisposeAsync().ConfigureAwait(false);
        }
    }

    // Our client against the peer's server.

    private async Task ClientAsync()
    {
        string login = row.Kind == "auth" ? row.Name : "";
        if (login == "pkcs11")
        {
            Token.Prepare(lab, work);
        }

        int port = Net.FreePort();
        var job = new ServerJob
        {
            Work = work, Lab = lab, Port = port, Pin = Pin, Rekey = Feature == "rekey", Kerberos = Kerberos, HostBased = login == "hostbased",
        };
        if (row.Kind == "hostkey")
        {
            job.HostKeys = [HostKeyType];
        }

        if (Feature == "rotation")
        {
            job.HostKeys = ["ed25519", "ecdsa256"];
        }

        if (Feature == "cert-host")
        {
            job.HostKeys = ["certified"];
            job.HostCertificate = true;
        }

        if (Feature == "refuse-shell")
        {
            throw new NotApplicableException("a peer's key restriction runs its command in place of a shell, so nothing is refused");
        }

        Command command = row.Peer.Server(job);
        if (Feature == "refuse-command")
        {
            if (row.Peer is not (OpenSshPeer or DropbearPeer))
            {
                throw new NotApplicableException("the driver's server has no command restriction");
            }

            RestrictKeys(command);
        }

        command.Directory = work;
        _serverProcess = Child.Start(command);
        await Net.WaitAsync(() => Net.IsListening(port), _serverProcess, "the peer's server", cancellationToken).ConfigureAwait(false);
        _relay = new Relay(port);

        await using TestAgent? loginAgent = login == "ssh-agent" ? await TestAgent.StartAsync(lab, work, cancellationToken).ConfigureAwait(false) : null;
        SshAgentClient? agentClient = loginAgent is null ? null : new SshAgentClient(new SshAgentOptions { SocketPath = loginAgent.Socket });
        _loaded = login switch
        {
            "ssh-agent" => [.. await SshCredential.AgentKeysAsync(agentClient!, cancellationToken).ConfigureAwait(false)],
            "pkcs11" => [.. await SshCredential.Pkcs11KeysAsync(Token.Module, (_, _, _) => ValueTask.FromResult<char[]?>(Token.Pin.ToCharArray()), cancellationToken).ConfigureAwait(false)],
            _ => [],
        };

        SshClientSettings settings = ClientSettings(_relay.Port);
        if (LegacyRsa)
        {
            await RequireOptInNamedAsync(settings).ConfigureAwait(false);
        }

        switch (Feature)
        {
            case "refuse-wrongkey":
                await ExpectAsync<SshAuthenticationException>(settings).ConfigureAwait(false);
                return;
            case "refuse-unknownhost":
                await ExpectAsync<SshHostKeyException>(settings).ConfigureAwait(false);
                return;
        }

        await using TestAgent? agent = Feature == "agent" ? await TestAgent.StartAsync(lab, work, cancellationToken).ConfigureAwait(false) : null;
        if (agent is not null)
        {
            settings = settings with { ForwardAgentSocket = agent.Socket };
        }

        if (Feature == "x11")
        {
            settings = settings with { X11 = SshX11Forwarding.TrustedFromEnvironment() };
        }

        await using SshConnection connection = await SshConnection.ConnectAsync(settings, cancellationToken).ConfigureAwait(false);
        await ClientFeatureAsync(connection, agent).ConfigureAwait(false);
        await RequireRekeyedAsync(() => _serverProcess.Log).ConfigureAwait(false);
    }

    // That the bytes arrived does not show that new keys were made. OpenSSH says when it takes them into use.
    private async Task RequireRekeyedAsync(Func<string> log)
    {
        if (Feature == "rekey" && row.Peer is OpenSshPeer)
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (log().Split("SSH2_MSG_NEWKEYS received").Length <= 2)
            {
                Require(watch.Elapsed < TimeSpan.FromSeconds(3), "the keys were exchanged only once");
                await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    // The peer servers read their own copy of authorized_keys where they can; restrict the one this server was given.
    private void RestrictKeys(Command command)
    {
        string restricted = Path.Combine(work, "restricted_keys");
        File.WriteAllLines(restricted, File.ReadAllLines(lab.AuthorizedKeys).Select(line => "command=\"exit 9\" " + line));
        File.SetUnixFileMode(restricted, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        if (row.Peer is DropbearPeer)
        {
            File.Copy(restricted, Path.Combine(work, "authorized", "authorized_keys"), overwrite: true);
            return;
        }

        string config = command.Arguments[^1];
        File.WriteAllLines(config, File.ReadAllLines(config)
            .Select(line => line.StartsWith("AuthorizedKeysFile ", StringComparison.Ordinal) ? "AuthorizedKeysFile " + restricted : line).ToArray());
    }

    private SshClientSettings ClientSettings(int port)
    {
        string login = row.Kind == "auth" ? row.Name : "publickey-ed25519";
        string key = Feature == "refuse-wrongkey" ? "wrong" : login switch
        {
            "publickey-rsa" => "client_rsa",
            "publickey-ecdsa256" => "client_ecdsa256",
            "certificate" => "client_certified",
            _ => "client_ed25519",
        };
        SshCredential credential = login switch
        {
            "password" => SshCredential.Password(Lab.Password),
            "gssapi-with-mic" => new SshGssapiCredential(),
            "keyboard-interactive" => new SshKeyboardInteractiveCredential((_, _, prompts, _) =>
                ValueTask.FromResult<IReadOnlyList<byte[]>>([.. prompts.Select(_ => Encoding.UTF8.GetBytes(Lab.Password))])),
            "ssh-agent" or "pkcs11" => _loaded[0],
            "hostbased" => new SshHostBasedCredential(
                SshCredential.Key(SshKeyFile.Read(File.ReadAllBytes(lab.KeyPath("client_host")))), Lab.ClientHost + ".", lab.User),
            "certificate" => SshCredential.Key(
                SshKeyFile.Read(File.ReadAllBytes(lab.KeyPath(key))),
                SshCertificate.ParseLine(File.ReadAllText(lab.KeyPath(key) + "-cert.pub").Trim())),
            _ => SshCredential.Key(SshKeyFile.Read(File.ReadAllBytes(lab.KeyPath(key)))),
        };

        string expected = lab.Fingerprint(Feature == "refuse-unknownhost" ? "wrong" : "host_" + HostKeyType);
        ISshHostKeyVerifier verifier = Feature switch
        {
            "cert-host" => SshHostKeyVerifiers.CertificateAuthorities(SshPublicKey.ParseAuthorizedKey(lab.PublicLine("ca"))),
            "rotation" => SshHostKeyVerifiers.KnownHostsUpdating(KnownHosts(port)),
            _ => SshHostKeyVerifiers.Fingerprint(expected),
        };

        return new SshClientSettings
        {
            // The service ticket is for host/localhost.
            Host = Kerberos ? "localhost" : "127.0.0.1",
            Port = port,
            UserName = lab.User,
            Credentials = [credential],
            HostKeyVerifier = verifier,
            Algorithms = Algorithms(SshRole.Client),
            Limits = Limits,
        };
    }

    private string KnownHosts(int port)
    {
        string path = Path.Combine(work, "known_hosts");
        File.WriteAllText(path, $"[127.0.0.1]:{port} {lab.PublicLine("host_ed25519")}\n");
        return path;
    }

    private async Task ExpectAsync<TException>(SshClientSettings settings)
        where TException : Exception
    {
        try
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(settings, cancellationToken).ConfigureAwait(false);
        }
        catch (TException)
        {
            return;
        }

        throw new RowFailedException($"connected where {typeof(TException).Name} was expected");
    }

    private async Task ExecCatAsync(SshConnection connection, int length)
    {
        // libssh's example server serves no more than its first window (see README.md).
        length = row.Peer is LibsshPeer ? 16 * 1024 : length;
        byte[] sent = RandomNumberGenerator.GetBytes(length);
        await using SshSession session = await connection.ExecuteAsync(
            row.Peer is LibsshPeer ? $"head -c {length}; exit 7" : "cat; exit 7", cancellationToken).ConfigureAwait(false);
        var received = new MemoryStream();
        Task read = session.StandardOutput.CopyToAsync(received, cancellationToken);
        await session.StandardInput.WriteAsync(sent, cancellationToken).ConfigureAwait(false);
        await session.StandardInput.DisposeAsync().ConfigureAwait(false);
        await read.ConfigureAwait(false);
        SshExit exit = await session.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        Require(received.ToArray().AsSpan().SequenceEqual(sent), $"cat returned {received.Length} of {length} bytes, or other bytes");
        Require(exit.Status == 7, $"exit status {exit.Status}, signal {exit.Signal}");
    }

    private static async Task<string> TalkAsync(SshSession session, string input, CancellationToken cancellationToken)
    {
        var received = new MemoryStream();
        Task read = session.StandardOutput.CopyToAsync(received, cancellationToken);
        await session.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(input), cancellationToken).ConfigureAwait(false);
        await read.ConfigureAwait(false);
        return Encoding.UTF8.GetString(received.ToArray());
    }

    private async Task ClientFeatureAsync(SshConnection connection, TestAgent? agent)
    {
        var loopback = new IPEndPoint(IPAddress.Loopback, 0);
        await using var echo = new EchoServer(loopback);
        switch (Feature)
        {
            case "shell":
                {
                    await using SshSession shell = await connection.OpenShellAsync(
                        new Messages.PtyRequest("xterm", 80, 24, 0, 0, new byte[] { 0 }), null, cancellationToken).ConfigureAwait(false);
                    string text = await TalkAsync(shell, "tty; echo done-$((40+2)); exit\n", cancellationToken).ConfigureAwait(false);
                    Require(text.Contains("done-42", StringComparison.Ordinal), "the shell did not answer: " + Output.Tail(text));
                    Require(row.Peer is DriverPeer || text.Contains("/dev/", StringComparison.Ordinal), "no terminal: " + Output.Tail(text));
                    return;
                }

            case "subsystem":
                {
                    await using SshSession session = await connection.OpenSubsystemAsync(Echo, cancellationToken).ConfigureAwait(false);
                    byte[] sent = RandomNumberGenerator.GetBytes(64 * 1024);
                    byte[] received = new byte[sent.Length];
                    Task write = session.StandardInput.WriteAsync(sent, cancellationToken).AsTask();
                    await session.StandardOutput.ReadExactlyAsync(received, cancellationToken).ConfigureAwait(false);
                    await write.ConfigureAwait(false);
                    Require(received.AsSpan().SequenceEqual(sent), "the subsystem changed the bytes");
                    return;
                }

            case "local":
                {
                    await using SshForward forward = await connection.ForwardLocalAsync(loopback, "127.0.0.1", echo.Port, cancellationToken).ConfigureAwait(false);
                    await Net.RoundTripAsync(forward.BoundEndPoint, cancellationToken).ConfigureAwait(false);
                    return;
                }

            case "remote":
                {
                    await using SshForward forward = await connection.ForwardRemoteAsync("127.0.0.1", 0, "127.0.0.1", echo.Port, cancellationToken).ConfigureAwait(false);
                    await Net.RoundTripAsync(new IPEndPoint(IPAddress.Loopback, forward.BoundPort), cancellationToken).ConfigureAwait(false);
                    return;
                }

            case "dynamic":
                {
                    await using SshForward forward = await connection.ForwardDynamicAsync(loopback, cancellationToken).ConfigureAwait(false);
                    await Net.SocksRoundTripAsync(forward.BoundPort, echo.Port, cancellationToken).ConfigureAwait(false);
                    return;
                }

            case "unix-local":
                {
                    string path = Path.Combine(work, "echo.sock");
                    await using var unix = new EchoServer(new UnixDomainSocketEndPoint(path));
                    await using SshForward forward = await connection.ForwardLocalAsync(loopback, path, cancellationToken).ConfigureAwait(false);
                    await Net.RoundTripAsync(forward.BoundEndPoint, cancellationToken).ConfigureAwait(false);
                    return;
                }

            case "unix-remote":
                {
                    string path = Path.Combine(work, "remote.sock");
                    await using SshForward forward = await connection.ForwardRemoteAsync(path, new IPEndPoint(IPAddress.Loopback, echo.Port), cancellationToken).ConfigureAwait(false);
                    await Net.RoundTripAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
                    return;
                }

            case "agent":
                {
                    SshResult listed = await connection.RunAsync("ssh-add -l", cancellationToken).ConfigureAwait(false);
                    Require(listed.StandardOutput.Contains(agent!.Fingerprint, StringComparison.Ordinal), "the agent did not reach the server: " + listed.StandardOutput);
                    return;
                }

            case "x11":
                {
                    SshResult shown = await connection.RunAsync("xdpyinfo", cancellationToken).ConfigureAwait(false);
                    Require(shown.StandardOutput.Contains("name of display", StringComparison.Ordinal), $"no X connection came through: exit {shown.ExitStatus} {shown.StandardError.Trim()}");
                    return;
                }

            case "jump":
                {
                    SshClientSettings through = ClientSettings(_relay!.Port);
                    await using SshConnection jumped = await SshConnection.ConnectAsync(through with { JumpHosts = [through] }, cancellationToken).ConfigureAwait(false);
                    await ExecCatAsync(jumped, 64 * 1024).ConfigureAwait(false);
                    return;
                }

            case "rotation":
                {
                    string expected = lab.PublicLine("host_ecdsa256").Split(' ')[1].Trim();
                    string known = Path.Combine(work, "known_hosts");
                    await connection.RunAsync("true", cancellationToken).ConfigureAwait(false);
                    await Net.WaitAsync(() => File.ReadAllText(known).Contains(expected, StringComparison.Ordinal), null,
                        "the second host key in known_hosts", cancellationToken).ConfigureAwait(false);
                    return;
                }

            case "scp-upload" or "scp-download":
                {
                    byte[] sent = RandomNumberGenerator.GetBytes(1 << 20);
                    string source = Path.Combine(work, "source.bin"), target = Path.Combine(work, "target.bin");
                    await File.WriteAllBytesAsync(source, sent, cancellationToken).ConfigureAwait(false);
                    if (Feature == "scp-upload")
                    {
                        await connection.UploadAsync(source, target, cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await connection.DownloadAsync(source, target, cancellationToken: cancellationToken).ConfigureAwait(false);
                    }

                    // An upload is complete when the peer's scp has answered for the last byte.
                    Require((await File.ReadAllBytesAsync(target, cancellationToken).ConfigureAwait(false)).AsSpan().SequenceEqual(sent), "the copy differs");
                    return;
                }

            case "refuse-command":
                {
                    SshResult result = await connection.RunAsync("echo allowed", cancellationToken).ConfigureAwait(false);
                    Require(result.ExitStatus == 9 && !result.StandardOutput.Contains("allowed", StringComparison.Ordinal),
                        $"the restriction did not hold: {result.ExitStatus} {result.StandardOutput}");
                    return;
                }

            case "rekey":
                await ExecCatAsync(connection, 8 << 20).ConfigureAwait(false);
                return;

            default:
                await ExecCatAsync(connection, 256 * 1024).ConfigureAwait(false);
                return;
        }
    }

    // The peer's client against our server.

    private SshServerSettings ServerSettings()
    {
        string[] types = Feature switch
        {
            _ when row.Kind == "hostkey" => [HostKeyType],
            "rotation" => ["ed25519", "ecdsa256"],
            _ => ["ed25519"],
        };
        ImmutableArray<SshHostKey> hostKeys = [.. types.Select(type =>
        {
            SshCertificate? certificate = Feature == "cert-host"
                ? SshCertificate.ParseLine(File.ReadAllText(lab.KeyPath("host_certified") + "-cert.pub").Trim())
                : null;
            string name = certificate is null ? "host_" + type : "host_certified";
            return new SshHostKey(SshKeyFile.Read(File.ReadAllBytes(lab.KeyPath(name))), certificate);
        })];

        var anywhere = new SshForwardRule("*", null) { AllowNonPublicAddresses = true };
        string scp = Path.Combine(work, "scp");
        Directory.CreateDirectory(scp);
        bool copying = Feature is "scp-upload" or "scp-download";
        var policy = new SshSessionPolicy
        {
            AllowExec = !copying && Feature is not ("refuse-command" or "refuse-shell"),
            AllowShell = !copying && Feature is not ("refuse-command" or "refuse-shell"),
            AllowPty = true,
            Subsystems = [Echo],
            LocalForwarding = [anywhere],
            RemoteForwarding = [anywhere],
            LocalStreamForwarding = [Path.Combine(work, "*")],
            RemoteStreamForwarding = [Path.Combine(work, "*")],
            AllowAgentForwarding = true,
            AllowX11Forwarding = true,
            Scp = copying ? new SshScpGrant(scp) { Read = true, Write = true } : null,
        };

        var settings = new SshServerSettings
        {
            HostKeys = hostKeys,
            Authenticator = SshAuthenticators.Any(
                SshAuthenticators.AuthorizedKeys(lab.AuthorizedKeys),
                SshAuthenticators.CertificateAuthorities(SshPublicKey.ParseAuthorizedKey(lab.PublicLine("ca"))),
                SshAuthenticators.Password((user, password, _) => ValueTask.FromResult(
                    CryptographicOperations.FixedTimeEquals(password.Span, Encoding.UTF8.GetBytes(Lab.Password)) ? new SshPrincipal(user) : null)),
                new KeyboardInteractive(),
                Kerberos ? SshAuthenticators.Kerberos(Realm) : new KeyboardInteractive(),
                new HostBased(lab)),
            Policy = policy,
            Audit = _audit,
            Algorithms = Algorithms(SshRole.Server),
            Limits = Limits,
            Subsystems = ImmutableDictionary<string, SshSessionHandler>.Empty.Add(Echo, async (session, token) =>
            {
                await session.StandardInput.CopyToAsync(session.StandardOutput, token).ConfigureAwait(false);
                return 0;
            }),
        };
        return settings.WithProcesses();
    }

    private async Task ServerAsync()
    {
        await using SshServerListener listener = await SshServer.ListenAsync(
            new IPEndPoint(IPAddress.Loopback, 0), ServerSettings(), cancellationToken).ConfigureAwait(false);
        _relay = new Relay(listener.LocalEndPoint.Port);
        var loopback = IPAddress.Loopback;
        await using var echo = new EchoServer(new IPEndPoint(loopback, 0));
        bool agentLogin = row is { Kind: "auth", Name: "ssh-agent" };
        if (row is { Kind: "auth", Name: "pkcs11" })
        {
            Token.Prepare(lab, work);
        }

        await using TestAgent? agent = Feature == "agent" || agentLogin ? await TestAgent.StartAsync(lab, work, cancellationToken).ConfigureAwait(false) : null;

        var job = new ClientJob
        {
            Work = work,
            Lab = lab,
            Port = _relay.Port,
            Operation = "exec",
            Arguments = ["cat; exit 7"],
            Pin = Pin,
            HostKey = HostKeyType,
            Rekey = Feature == "rekey",
            Agent = Feature == "agent" ? agent!.Socket : null,
            LoginAgent = agentLogin ? agent!.Socket : null,
        };
        if (row.Kind == "auth")
        {
            (job.Key, job.Auth, job.Certificate) = row.Name switch
            {
                "publickey-rsa" => ("client_rsa", "publickey", false),
                "publickey-ecdsa256" => ("client_ecdsa256", "publickey", false),
                "certificate" => ("client_certified", "publickey", true),
                "password" or "keyboard-interactive" or "gssapi-with-mic" or "pkcs11" or "hostbased" => ("client_ed25519", row.Name, false),
                "ssh-agent" => ("client_ed25519", "agent", false),
                _ => ("client_ed25519", "publickey", false),
            };
        }

        switch (Feature)
        {
            case "shell":
                job.Operation = "shell";
                job.Arguments = [];
                break;
            case "subsystem":
                job.Operation = "subsystem";
                job.Arguments = [Echo];
                break;
            case "agent":
                job.Arguments = ["ssh-add -l"];
                break;
            case "x11":
                job.Arguments = ["xdpyinfo"];
                job.X11 = true;
                break;
            case "jump":
                job.Jump = true;
                break;
            case "cert-host":
                job.HostCertificate = true;
                break;
            case "rotation":
                job.UpdateHostKeys = true;
                job.Arguments = ["true"];
                break;
            case "refuse-wrongkey":
                job.Key = "wrong";
                job.Arguments = ["touch ran"];
                break;
            case "refuse-unknownhost":
                job.WrongHostKey = true;
                job.Arguments = ["touch ran"];
                break;
            case "refuse-command":
                job.Arguments = ["touch ran"];
                break;
            case "refuse-shell":
                job.Operation = "shell";
                job.Arguments = [];
                break;
        }

        switch (Feature)
        {
            case "local" or "dynamic" or "unix-local" or "remote" or "unix-remote":
                await ForwardFromPeerAsync(job, echo).ConfigureAwait(false);
                return;
            case "scp-upload" or "scp-download":
                await CopyFromPeerAsync(job).ConfigureAwait(false);
                return;
        }

        byte[] input = Feature switch
        {
            "shell" => Encoding.UTF8.GetBytes("tty; echo done-$((40+2)); exit\n"),
            "rekey" => RandomNumberGenerator.GetBytes(8 << 20),
            "agent" or "x11" or "rotation" or "refuse-wrongkey" or "refuse-unknownhost" or "refuse-command" => [],
            // Typed ahead of the refusal; it must reach no shell.
            "refuse-shell" => Encoding.UTF8.GetBytes($"touch {Path.Combine(work, "ran")}; exit\n"),
            _ => RandomNumberGenerator.GetBytes(64 * 1024),
        };
        string marker = Path.Combine(work, "ran");
        if (Feature.StartsWith("refuse-", StringComparison.Ordinal) && Feature != "refuse-shell")
        {
            job.Arguments = [$"touch {marker}"];
        }

        Command command = row.Peer.Client(job);
        command.Directory = work;
        await using Child child = Child.Start(command);
        Output output;
        try
        {
            // Every client must end by itself, a refused one included: the server closes the channel.
            output = await child.FinishAsync(input, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            _clientLog = child.Log;
            throw new RowFailedException("the peer did not end: " + Output.Tail(child.Log));
        }

        _clientLog = output.Stderr;
        await RequireRekeyedAsync(() => output.Stderr).ConfigureAwait(false);

        switch (Feature)
        {
            case "refuse-wrongkey" or "refuse-unknownhost" or "refuse-command" or "refuse-shell":
                // A refusal is a command that never ran, seen by our server too, and a failed program. The greeting shows the
                // peer got to us. dbclient 2026.95 exits 0 when the server disconnects it.
                Require(!File.Exists(marker) && !_audit.Events.OfType<SshSessionAudit>().Any(), "not refused: " + output.Summary);
                Require(Feature is "refuse-command" or "refuse-shell"
                    ? _audit.Events.OfType<SshRefusalAudit>().Any()
                    : !_audit.Events.OfType<SshAuthenticationAudit>().Any(a => a.Accepted && !a.IsQuery), "our server did not refuse: " + output.Summary);
                Require(output.Code != 0 || row.Peer is DropbearPeer, "the peer saw no failure: " + output.Summary);
                Require(_relay.Handshake.Client.Identification is not null, "the peer never connected: " + output.Summary);
                return;
            case "shell":
                Require(output.Text.Contains("done-42", StringComparison.Ordinal) && output.Text.Contains("/dev/", StringComparison.Ordinal),
                    "no shell with a terminal: " + output.Summary);
                return;
            case "subsystem":
                Require(output.Stdout.AsSpan().SequenceEqual(input), "the subsystem did not echo: " + output.Summary);
                return;
            case "agent":
                Require(output.Text.Contains(agent!.Fingerprint, StringComparison.Ordinal), "the agent did not reach us: " + output.Summary);
                return;
            case "x11":
                Require(output.Text.Contains("name of display", StringComparison.Ordinal), "no X connection came through: " + output.Summary);
                return;
            case "rotation":
                Require(File.ReadAllText(Path.Combine(work, "known_hosts")).Contains(lab.PublicLine("host_ecdsa256").Split(' ')[1].Trim(), StringComparison.Ordinal),
                    "the second host key was not learned: " + output.Summary);
                return;
            default:
                Require(output.Stdout.AsSpan().SequenceEqual(input), $"cat returned {output.Stdout.Length} of {input.Length} bytes; {output.Summary}");
                Require(output.Code == 7, "exit status not passed on: " + output.Summary);
                return;
        }
    }

    private async Task ForwardFromPeerAsync(ClientJob job, EchoServer echo)
    {
        int port = Net.FreePort();
        string socket = Path.Combine(work, "forward.sock");
        await using EchoServer? unix = Feature == "unix-local" ? new EchoServer(new UnixDomainSocketEndPoint(socket)) : null;
        bool drivers = row.Peer is DriverPeer;
        job.Operation = Feature;
        job.Arguments = Feature switch
        {
            "local" => drivers ? [$"127.0.0.1:{port}", $"127.0.0.1:{echo.Port}"] : [$"127.0.0.1:{port}:127.0.0.1:{echo.Port}"],
            "unix-local" => drivers ? [$"127.0.0.1:{port}", socket] : [$"127.0.0.1:{port}:{socket}"],
            "dynamic" => [$"127.0.0.1:{port}"],
            "remote" => drivers ? [$"127.0.0.1:{port}", $"127.0.0.1:{echo.Port}"] : [$"127.0.0.1:{port}:127.0.0.1:{echo.Port}"],
            _ => drivers ? [socket, $"127.0.0.1:{echo.Port}"] : [$"{socket}:127.0.0.1:{echo.Port}"],
        };

        Command command = row.Peer.Client(job);
        command.Directory = work;
        await using Child child = Child.Start(command);
        // Our drivers say when the forwarding is set up. Waiting for the socket is not enough for them: the server listens before its
        // reply arrives, and golang.org/x/crypto/ssh refuses a channel for a forward whose reply it has not handled yet (observed).
        await Net.WaitAsync(() => drivers ? child.Printed("ready ") : Feature == "unix-remote" ? File.Exists(socket) : Net.IsListening(port),
            child, "the forwarding", cancellationToken).ConfigureAwait(false);
        try
        {
            await (Feature switch
            {
                "dynamic" => Net.SocksRoundTripAsync(port, echo.Port, cancellationToken),
                "unix-remote" => Net.RoundTripAsync(new UnixDomainSocketEndPoint(socket), cancellationToken),
                _ => Net.RoundTripAsync(new IPEndPoint(IPAddress.Loopback, port), cancellationToken),
            }).ConfigureAwait(false);
        }
        finally
        {
            _clientLog = child.Log;
        }
    }

    private async Task CopyFromPeerAsync(ClientJob job)
    {
        byte[] sent = RandomNumberGenerator.GetBytes(1 << 20);
        bool upload = Feature == "scp-upload";
        string local = Path.Combine(work, "local.bin"), served = Path.Combine(work, "scp", "served.bin");
        await File.WriteAllBytesAsync(upload ? local : served, sent, cancellationToken).ConfigureAwait(false);
        job.Operation = upload ? "upload" : "download";

        // Paths on our server are relative to the directory the policy grants.
        job.Arguments = upload ? [local, "served.bin"] : ["served.bin", local];
        Command command = row.Peer.Client(job);
        command.Directory = work;
        await using Child child = Child.Start(command);
        Output output = await child.FinishAsync(null, cancellationToken).ConfigureAwait(false);
        _clientLog = output.Stderr;
        Require(output.Code == 0, output.Summary);
        Require((await File.ReadAllBytesAsync(upload ? served : local, cancellationToken).ConfigureAwait(false)).AsSpan().SequenceEqual(sent), "the copy differs");
    }

    private sealed class KeyboardInteractive : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["keyboard-interactive"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
            ValueTask.FromResult(attempt switch
            {
                SshKeyboardInteractiveAttempt { Responses: null } => SshAuthenticationResult.Prompt("", "", new Messages.SshPrompt("Password: ", false)),
                SshKeyboardInteractiveAttempt { Responses: [var answer] } when
                    CryptographicOperations.FixedTimeEquals(answer.Span, Encoding.UTF8.GetBytes(Lab.Password)) =>
                    SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName)),
                _ => SshAuthenticationResult.Reject,
            });
    }

    // The core has verified the signature by the time this is asked; what is left is which host is trusted.
    private sealed class HostBased(Lab lab) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["hostbased"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
            ValueTask.FromResult(attempt is SshHostBasedAttempt host && host.ClientUserName == lab.User
                && Convert.ToBase64String(host.HostKey.Blob.Span) == lab.PublicLine("client_host").Split(' ')[1].Trim()
                    ? SshAuthenticationResult.Accept(new SshPrincipal(host.UserName))
                    : SshAuthenticationResult.Reject);
    }
}

/// <summary>What our server recorded in one row.</summary>
internal sealed class Audit : ISshAuditSink
{
    public ConcurrentQueue<SshAuditEvent> Events { get; } = new();

    public void Record(SshAuditEvent auditEvent) => Events.Enqueue(auditEvent);
}

/// <summary>An ssh-agent of the run's own, holding one test key.</summary>
internal sealed class TestAgent : IAsyncDisposable
{
    private readonly Child _process;

    private TestAgent(Child process, string socket, string fingerprint)
    {
        _process = process;
        Socket = socket;
        Fingerprint = fingerprint;
    }

    public string Socket { get; }

    public string Fingerprint { get; }

    public static async Task<TestAgent> StartAsync(Lab lab, string work, CancellationToken cancellationToken)
    {
        string socket = Path.Combine(work, "agent.sock");
        Child process = Child.Start(new Command("ssh-agent", "-D", "-a", socket));
        await Net.WaitAsync(() => File.Exists(socket), process, "ssh-agent", cancellationToken).ConfigureAwait(false);
        var add = new Command("ssh-add", "-q", lab.KeyPath("client_ed25519"));
        add.Environment["SSH_AUTH_SOCK"] = socket;
        await using Child adding = Child.Start(add);
        Output output = await adding.FinishAsync(null, cancellationToken).ConfigureAwait(false);
        return output.Code == 0
            ? new TestAgent(process, socket, lab.Fingerprint("client_ed25519"))
            : throw new RowFailedException("ssh-add: " + output.Summary);
    }

    public ValueTask DisposeAsync() => _process.DisposeAsync();
}
