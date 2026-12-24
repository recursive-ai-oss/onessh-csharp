using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;
using OneSsh.Tests.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>The calls a program reaches for first: key files by path, proxies, what was negotiated, running a server.</summary>
public sealed class FirstUseApiTests : IDisposable
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private readonly string _directory = Directory.CreateTempSubdirectory("onessh-first-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string At(string name) => Path.Combine(_directory, name);

    // Each row: the program that writes the file, its arguments without the output option, and the passphrase.
    [Theory]
    [InlineData("ssh-keygen", "-t rsa -b 2048 -m PEM", "")]
    [InlineData("ssh-keygen", "-t rsa -b 2048 -m PEM", "secret words")]
    [InlineData("ssh-keygen", "-t rsa -b 2048 -m PKCS8", "")]
    [InlineData("ssh-keygen", "-t rsa -b 2048 -m PKCS8", "secret words")]
    [InlineData("ssh-keygen", "-t ecdsa -b 256 -m PEM", "")]
    [InlineData("ssh-keygen", "-t ecdsa -b 384 -m PEM", "secret words")]
    [InlineData("ssh-keygen", "-t ecdsa -b 521 -m PKCS8", "secret words")]
    [InlineData("openssl", "genpkey -algorithm ed25519", "")]
    [InlineData("openssl", "genpkey -algorithm RSA -aes-256-cbc", "secret words")]
    [InlineData("openssl", "ecparam -name prime256v1 -genkey", "")]
    [InlineData("openssl", "genrsa -traditional -aes256", "secret words")]
    [InlineData("openssl", "genrsa -traditional -des3", "secret words")]
    public void PemKeyFilesOpenAsSshKeygenReadsThem(string program, string arguments, string passphrase)
    {
        if (Environment.GetEnvironmentVariable("ONESSH_OPENSSH") is null)
        {
            // Apple builds ssh-keygen on LibreSSL.
            Assert.SkipWhen(
                OperatingSystem.IsMacOS() && program == "ssh-keygen" && arguments.Contains("ecdsa", StringComparison.Ordinal),
                "Apple's ssh-keygen writes the curve's parameters instead of its name; such files are not read yet.");
            Assert.SkipWhen(
                arguments.EndsWith("ed25519", StringComparison.Ordinal),
                "Many a system's ssh-keygen cannot read an Ed25519 key in PKCS #8. Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        string path = At("key");
        if (program == "ssh-keygen")
        {
            Run(program, [.. arguments.Split(' '), "-q", "-N", passphrase, "-f", path]);
            File.Delete(path + ".pub");
        }
        else
        {
            string[] parts = arguments.Split(' ');
            string[] protect = passphrase.Length == 0 ? [] : [parts[0] == "genpkey" ? "-pass" : "-passout", "pass:" + passphrase];

            // genrsa takes the key size after its options.
            Run(program, [.. parts, .. protect, "-out", path, .. parts[0] == "genrsa" ? ["2048"] : Array.Empty<string>()]);
            Restrict(path);
        }

        SshPublicKey expected = PublicKeyOf(path, passphrase);
        using (ISigningKey key = SshKeyFile.Load(path, passphrase))
        {
            Assert.Equal(expected, SshPublicKey.FromPublicKeyInfo(key.PublicKey));
        }

        using SshPublicKeyCredential credential = SshCredential.PrivateKeyFile(path, passphrase);
        Assert.Equal(expected, credential.PublicKey);
        if (passphrase.Length > 0)
        {
            Assert.Throws<PkcsPasswordException>(() => SshKeyFile.Load(path, "wrong"));
            Assert.Throws<PkcsPasswordException>(() => SshKeyFile.Load(path));

            // The public key of an encrypted PEM file is not in the clear: it takes the file beside it.
            NotSupportedException no = Assert.Throws<NotSupportedException>(() => SshCredential.PrivateKeyFile(path, _ => new((char[]?)null)));
            Assert.Contains("ssh-keygen -y", no.Message, StringComparison.Ordinal);
            File.WriteAllText(path + ".pub", $"{expected.TypeName} {Convert.ToBase64String(expected.Blob.Span)}\n");
            using SshPublicKeyCredential later = SshCredential.PrivateKeyFile(path, _ => new(passphrase.ToCharArray()));
            Assert.Equal(expected, later.PublicKey);
        }
    }

    [Fact]
    public void AFormThatCannotBeReadNamesTheConversion()
    {
        NotSupportedException no = Assert.Throws<NotSupportedException>(
            () => SshKeyFile.Read("-----BEGIN OTHER PRIVATE KEY-----\nAAAA\n-----END OTHER PRIVATE KEY-----\n"u8));
        Assert.Contains("ssh-keygen -p -f", no.Message, StringComparison.Ordinal);
        Assert.Throws<SshParseException>(() => SshKeyFile.Read("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"u8));
        Assert.Throws<SshParseException>(() => SshKeyFile.Read("-----BEGIN RSA PRIVATE KEY-----\n???\n"u8));
        Assert.Throws<SshParseException>(() => SshKeyFile.Read("ssh-ed25519 AAAA"u8));
        Assert.Throws<SshParseException>(() => SshKeyFile.Read(new byte[70_000]));
        Assert.Throws<SshParseException>(
            () => SshKeyFile.Read("-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n"u8));
    }

    [Theory]
    [InlineData("-t rsa -b 2048 -m PEM", "")]
    [InlineData("-t ecdsa -m PKCS8", "secret words")]
    public async Task PemKeysLogInToSshdAsTheyDoForSsh(string type, string passphrase)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix only.");
            return;
        }

        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string path = At("key");
        Run("ssh-keygen", [.. type.Split(' '), "-q", "-N", passphrase, "-f", path]);
        sshd.Authorize(path + ".pub");

        using SshPublicKeyCredential credential = SshCredential.PrivateKeyFile(path, passphrase);
        SshClientSettings settings = SshClientSettings.For(
            $"{Environment.UserName}@127.0.0.1:{sshd.Port}", SshHostKeyVerifiers.KnownHosts(sshd.KnownHosts), credential);
        await using (SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience))
        {
            Assert.Equal("SSH-2.0-OpenSSH_10.6", connection.TransportInfo.PeerIdentification);
            Assert.True(connection.TransportInfo.Algorithms.StrictKeyExchange);

            // The default terminal, with no modes, is one sshd takes.
            await using SshSession size = await connection.ExecuteAsync(new SshCommand("echo $TERM; stty size") { Terminal = new PtyRequest() });
            Assert.Equal("xterm\r\n24 80\r\n", await new StreamReader(size.StandardOutput).ReadToEndAsync().WaitAsync(Patience));
        }

        // The same file as an identity file of the one-line calls, encrypted ones asked about.
        foreach (bool beside in new[] { true, false })
        {
            if (!beside)
            {
                File.Delete(path + ".pub");
            }

            string home = At("home" + beside);
            Directory.CreateDirectory(Path.Combine(home, ".ssh"));
            File.WriteAllText(Path.Combine(home, ".ssh", "config"),
                $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n IdentityFile {path}\n IdentitiesOnly yes\n UserKnownHostsFile {sshd.KnownHosts}\n");
            Restrict(Path.Combine(home, ".ssh", "config"));
            string askpass = At("askpass");
            File.WriteAllText(askpass, $"#!/bin/sh\necho '{passphrase}'\n");
            File.SetUnixFileMode(askpass, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var variables = new Dictionary<string, string>
            {
                ["HOME"] = home, ["USER"] = Environment.UserName, ["SSH_ASKPASS"] = askpass, ["SSH_ASKPASS_REQUIRE"] = "force",
            };
            var environment = new SshEnvironment(name => variables.GetValueOrDefault(name), () => variables.Keys, Path.Combine(home, "etc")) { UsesAskPass = true };
            await using SshConnection configured = await ConfiguredAsync(environment, beside);
            Assert.Equal(0, (await configured.RunAsync("true")).ExitStatus);
        }
    }

    private static async Task<SshConnection> ConfiguredAsync(SshEnvironment environment, bool beside)
    {
        try
        {
            return await Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience);
        }
        catch (SshException e)
        {
            throw new InvalidOperationException($"With the .pub file: {beside}. {e.Message}", e);
        }
    }

    [Fact]
    public void AHostKeyIsMadeOnceAndRefusedWhenOthersCanReadIt()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix only.");
            return;
        }

        string path = At("keys/host");
        SshPublicKey made;
        using (SshHostKey key = SshHostKey.LoadOrCreate(path))
        {
            made = key.PublicKey;
            Assert.Equal(SshKeyType.Ed25519, made.Type);
        }

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        using (SshHostKey again = SshHostKey.LoadOrCreate(path))
        using (SshHostKey loaded = SshHostKey.FromFile(path))
        {
            Assert.Equal(made, again.PublicKey);
            Assert.Equal(made, loaded.PublicKey);
        }

        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.GroupRead);
        Assert.Throws<UnauthorizedAccessException>(() => SshHostKey.LoadOrCreate(path));
        Assert.Throws<UnauthorizedAccessException>(() => SshHostKey.FromFile(path));

        File.WriteAllText(At("junk"), "junk");
        Restrict(At("junk"));
        Assert.Throws<IOException>(() => SshHostKey.LoadOrCreate(At("junk")));
        Assert.Equal("junk", File.ReadAllText(At("junk")));
    }

    [Fact]
    public void NamedAlgorithmsAreAddedToTheirLists()
    {
        SshAlgorithmPreferences defaults = SshAlgorithms.Default(SshRole.Client);
        SshAlgorithmPreferences added = defaults.Add("ssh-rsa", "aes128-cbc", "hmac-sha1", "diffie-hellman-group14-sha1", "aes128-cbc");
        Assert.Equal([.. defaults.HostKey, "ssh-rsa"], added.HostKey);
        Assert.Equal([.. defaults.PublicKey, "ssh-rsa"], added.PublicKey);
        Assert.Equal(defaults.CertificateAuthority, added.CertificateAuthority);
        Assert.Equal([.. defaults.Ciphers, "aes128-cbc"], added.Ciphers);
        Assert.Equal([.. defaults.Macs, "hmac-sha1"], added.Macs);
        Assert.Equal([.. defaults.KeyExchange, "diffie-hellman-group14-sha1"], added.KeyExchange);
        Assert.Throws<ArgumentException>(() => defaults.Add("+ssh-rsa"));
        Assert.Throws<ArgumentException>(() => defaults.Add("arcfour"));
    }

    [Fact]
    public void SettingsComeFromADestination()
    {
        ISshHostKeyVerifier verifier = SshHostKeyVerifiers.AcceptAnyInsecure();
        (string User, string Host, int Port) Parts(string destination)
        {
            SshClientSettings settings = SshClientSettings.For(destination, verifier);
            return (settings.UserName, settings.Host, settings.Port);
        }

        Assert.Equal(("a", "host", 22), Parts("a@host"));
        Assert.Equal(("a", "host", 2222), Parts("a@host:2222"));
        Assert.Equal(("a@corp", "host", 22), Parts("a@corp@host"));
        Assert.Equal(("a", "::1", 22), Parts("a@::1"));
        Assert.Equal(("a", "::1", 22), Parts("a@[::1]"));
        Assert.Equal(("a", "::1", 2222), Parts("a@[::1]:2222"));
        Assert.Equal(("a", "host", 2222), Parts("ssh://a@host:2222"));
        foreach (string bad in new[] { "host", "a@host:0", "a@host:x", "a@ho st", "a@[host]", "@host", "a@" })
        {
            Assert.Throws<ArgumentException>(() => SshClientSettings.For(bad, verifier));
        }
    }

    private static SshServerSettings Server(params SshHostKey[] keys) => new()
    {
        HostKeys = [.. keys],
        Authenticator = SshAuthenticators.Password((_, _, _) => new(new SshPrincipal("alice"))),
        Policy = new SshSessionPolicy { AllowExec = true, AllowShell = true, AllowPty = true, Subsystems = ["echo"] },
        Exec = async (session, token) =>
        {
            await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(session.Transport!.Algorithms.KeyExchange), token);
            return 0;
        },
        Shell = async (session, token) =>
        {
            PtyRequest? terminal = session.Terminal;
            await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes($"{terminal?.Terminal} {terminal?.Columns}x{terminal?.Rows}"), token);
            return 0;
        },
    };

    private static SshClientSettings Login(int port, ISshHostKeyVerifier verifier) =>
        SshClientSettings.For($"alice@127.0.0.1:{port}", verifier, SshCredential.Password("x"));

    [Fact]
    public async Task ADrainTimeoutLongerThanATimerTakesIsNoError()
    {
        using ISigningKey key = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(key)],
            Authenticator = SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(null)),
        };
        using var stop = new CancellationTokenSource();
        var listening = new TaskCompletionSource<IPEndPoint>();
        Task serving = SshServer.RunAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, TimeSpan.MaxValue, listening.SetResult, stop.Token);
        await listening.Task.WaitAsync(Patience);

        await stop.CancelAsync();

        await serving.WaitAsync(Patience);
    }

    [Fact]
    public async Task WhatWasNegotiatedShowsOnBothSidesAndFollowsRekeys()
    {
        using SshHostKey host = SshHostKey.LoadOrCreate(At("host"));
        var audit = new Recorder();
        using var stop = new CancellationTokenSource();
        var listening = new TaskCompletionSource<IPEndPoint>();
        SshServerSettings server = Server(host).WithSubsystem("echo", async (session, token) =>
        {
            await session.StandardInput.CopyToAsync(session.StandardOutput, token);
            return 0;
        }) with
        {
            Audit = audit,
        };
        Task serving = SshServer.RunAsync(new IPEndPoint(IPAddress.Loopback, 0), server, TimeSpan.FromSeconds(5), listening.SetResult, stop.Token);
        int port = (await listening.Task.WaitAsync(Patience)).Port;

        SshClientSettings settings = Login(port, SshHostKeyVerifiers.PublicKey(host.PublicKey)) with
        {
            Limits = SshLimits.Default with { RekeyAfterBytes = 64 * 1024 },
        };
        await using (SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience))
        {
            SshTransportInfo first = connection.TransportInfo;
            Assert.Equal(host.PublicKey, first.HostKey);
            Assert.Null(first.HostCertificate);
            Assert.Equal("ssh-ed25519", first.Algorithms.HostKey);
            Assert.StartsWith("SSH-2.0-OneSsh", first.PeerIdentification, StringComparison.Ordinal);
            Assert.Equal(first.Algorithms.KeyExchange, (await connection.RunAsync("kex")).StandardOutput);

            await using (SshSession echo = await connection.OpenSubsystemAsync("echo"))
            {
                var sent = new byte[512 * 1024];
                Task writing = Task.Run(async () =>
                {
                    await echo.StandardInput.WriteAsync(sent);
                    await echo.StandardInput.DisposeAsync();
                });
                await echo.StandardOutput.CopyToAsync(Stream.Null).WaitAsync(Patience);
                await writing;
            }

            Assert.NotSame(first, connection.TransportInfo);
            Assert.Equal(first.Algorithms, connection.TransportInfo.Algorithms);

            await using SshSession shell = await connection.OpenShellAsync(new PtyRequest());
            Assert.Equal("xterm 80x24", await new StreamReader(shell.StandardOutput).ReadToEndAsync().WaitAsync(Patience));
        }

        stop.Cancel();
        await serving.WaitAsync(Patience);
        SshKeyExchangeAudit[] exchanges = [.. audit.Events.OfType<SshKeyExchangeAudit>()];
        Assert.True(exchanges.Length > 1);
        Assert.True(exchanges[0].IsInitial);
        Assert.False(exchanges[1].IsInitial);
        Assert.All(exchanges, e => Assert.Equal(host.PublicKey, e.Transport.HostKey));
        await Assert.ThrowsAsync<SocketException>(() => SshConnection.ConnectAsync(settings).WaitAsync(Patience));
    }

    [Fact]
    public async Task APinOfAnyHostKeyIsAcceptedAndAnotherKeyIsStillRefused()
    {
        using ISigningKey ed25519 = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
        using ISigningKey ecdsa = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        using ISigningKey rsa = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        SshHostKey[] keys = [new(ed25519), new(ecdsa), new(rsa)];
        await using SshServerListener server = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), Server(keys));
        int port = server.LocalEndPoint.Port;

        foreach (SshHostKey key in keys)
        {
            ISshHostKeyVerifier pin = SshHostKeyVerifiers.Fingerprint(key.PublicKey.Fingerprint);
            await using SshConnection connection = await SshConnection.ConnectAsync(Login(port, pin)).WaitAsync(Patience);
            Assert.Equal(key.PublicKey, connection.TransportInfo.HostKey);
        }

        // Through a jump host too, whose own pin is of another type again.
        SshClientSettings jump = Login(port, SshHostKeyVerifiers.Fingerprint(keys[2].PublicKey.Fingerprint));
        await using SshServerListener target = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), Server(keys));
        SshSessionPolicy forwarding = new() { LocalForwarding = [new SshForwardRule("127.0.0.1", target.LocalEndPoint.Port) { AllowNonPublicAddresses = true }] };
        await using SshServerListener bastion = await SshServer.ListenAsync(
            new IPEndPoint(IPAddress.Loopback, 0), Server(keys) with { Policy = forwarding });
        await using (SshConnection through = await SshConnection.ConnectAsync(
            Login(target.LocalEndPoint.Port, SshHostKeyVerifiers.Fingerprint(keys[1].PublicKey.Fingerprint)) with
            {
                JumpHosts = [jump with { Port = bastion.LocalEndPoint.Port }],
            }).WaitAsync(Patience))
        {
            Assert.Equal(keys[1].PublicKey, through.TransportInfo.HostKey);
        }

        using ISigningKey other = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        SshHostKeyMismatchException refused = await Assert.ThrowsAsync<SshHostKeyMismatchException>(() => SshConnection.ConnectAsync(
            Login(port, SshHostKeyVerifiers.Fingerprint(new SshHostKey(other).PublicKey.Fingerprint))).WaitAsync(Patience));
        Assert.Equal(keys[0].PublicKey, refused.HostKey);
    }

    [Fact]
    public async Task CancellingACommandEndsTheProgramOnSshd()
    {
        Assert.SkipUnless(Directory.Exists("/proc"), "The program is looked for in /proc.");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        for (int turn = 0; turn < 8; turn++)
        {
            bool lines = turn % 2 == 1;
            string file = At("pid" + turn);
            string command = $"echo $$ > {file}; echo up; exec sleep 600";
            using var cancel = new CancellationTokenSource();
            Task running = lines
                ? Task.Run(async () =>
                {
                    await foreach (string _ in connection.RunLinesAsync(command, cancel.Token))
                    {
                    }
                })
                : connection.RunAsync(command, cancel.Token);
            await SshRig.Until(() => File.Exists(file) && File.ReadAllText(file).EndsWith('\n'));
            int pid = int.Parse(File.ReadAllText(file), System.Globalization.CultureInfo.InvariantCulture);

            cancel.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running.WaitAsync(Patience));
            await SshRig.Until(() => !Directory.Exists($"/proc/{pid}"), "the program to end");
        }
    }

    // ssh -D is a SOCKS4a and SOCKS5 proxy without a login.
    [Theory]
    [InlineData(5)]
    [InlineData(4)]
    public async Task SocksProxyOfSshReachesSshd(int version)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        int proxyPort = TestPorts.Free();
        using Process ssh = Start(Path.Combine(SshdFixture.OpenSsh!, "bin", "ssh"),
            ["-F", "none", "-N", "-D", $"127.0.0.1:{proxyPort}", "-i", sshd.UserKey, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                "-o", $"UserKnownHostsFile={sshd.KnownHosts}", "-p", $"{sshd.Port}", $"{Environment.UserName}@127.0.0.1"]);
        try
        {
            await Listening(proxyPort);
            SshProxy proxy = version == 5 ? SshProxy.Socks5("127.0.0.1", proxyPort) : SshProxy.Socks4a("127.0.0.1", proxyPort, "me");
            await ThroughAsync(sshd, proxy, "127.0.0.1");
            await ThroughAsync(sshd, proxy, "localhost");
        }
        finally
        {
            ssh.Kill();
            await ssh.WaitForExitAsync();
        }
    }

    [Theory]
    [InlineData("socks5")]
    [InlineData("http")]
    public async Task ProxiesWithALoginReachSshd(string kind)
    {
        string? tools = Environment.GetEnvironmentVariable("ONESSH_PROXIES");
        Assert.SkipWhen(tools is null, "Set ONESSH_PROXIES to a directory filled by tools/peers/proxies.sh to run this.");
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        int port = TestPorts.Free();
        File.WriteAllText(At("tinyproxy.conf"),
            $"Port {port}\nListen 127.0.0.1\nTimeout 60\nBasicAuth me secret\nConnectPort {sshd.Port}\nLogFile \"{At("tinyproxy.log")}\"\n");
        using Process program = kind == "socks5"
            ? Start(Path.Combine(tools!, "usr/bin/microsocks"), ["-q", "-i", "127.0.0.1", "-p", $"{port}", "-u", "me", "-P", "secret"])
            : Start(Path.Combine(tools!, "usr/bin/tinyproxy"), ["-d", "-c", At("tinyproxy.conf")]);
        try
        {
            await Listening(port);
            Func<string?, string?, SshProxy> proxy = kind == "socks5"
                ? (user, password) => SshProxy.Socks5("127.0.0.1", port, user, password)
                : (user, password) => SshProxy.HttpConnect("127.0.0.1", port, user, password);

            await ThroughAsync(sshd, proxy("me", "secret"), "127.0.0.1");
            // microsocks takes only the first address of a name, which for localhost may be ::1, where sshd does not listen.
            if (kind == "http")
            {
                await ThroughAsync(sshd, proxy("me", "secret"), "localhost");
            }
            await Assert.ThrowsAsync<SshProxyException>(() => proxy("me", "wrong").To("127.0.0.1", sshd.Port)(default).AsTask().WaitAsync(Patience));
            SshProxyException none = await Assert.ThrowsAsync<SshProxyException>(
                () => proxy(null, null).To("127.0.0.1", sshd.Port)(default).AsTask().WaitAsync(Patience));
            Assert.NotNull(none.ReplyCode);
        }
        finally
        {
            program.Kill();
            await program.WaitForExitAsync();
        }
    }

    // Answers that no working proxy gives.
    [Theory]
    [InlineData("socks5", "HTTP/1.1 400 no\r\n\r\n")]
    [InlineData("socks5", "\u0005\u0000\u0005\u0005\u0000\u0001")]
    [InlineData("socks5", "\u0005")]
    [InlineData("socks4", "\u0000[\u0000\u0000\u0000\u0000\u0000\u0000")]
    [InlineData("http", "SSH-2.0-x\r\n")]
    [InlineData("http", "HTTP/1.1 OK\r\n\r\n")]
    [InlineData("http", "HTTP/1.1 502 Bad Gateway\r\n\r\n")]
    [InlineData("http", "HTTP/1.1 200 ")]
    [InlineData("http", "endless")]
    public async Task AProxyThatMisbehavesIsATypedError(string kind, string answer)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task serving = Task.Run(async () =>
        {
            using Socket socket = await listener.AcceptSocketAsync();
            byte[] bytes = Encoding.Latin1.GetBytes(answer == "endless" ? "HTTP/1.1 200 " + new string('x', 20_000) : answer);
            await socket.SendAsync(bytes);
            socket.Shutdown(SocketShutdown.Send);
            var buffer = new byte[1024];
            try
            {
                while (await socket.ReceiveAsync(buffer) > 0)
                {
                }
            }
            catch (SocketException)
            {
            }
        });
        SshProxy proxy = kind switch
        {
            "socks5" => SshProxy.Socks5("127.0.0.1", port),
            "socks4" => SshProxy.Socks4a("127.0.0.1", port),
            _ => SshProxy.HttpConnect("127.0.0.1", port),
        };

        await Assert.ThrowsAsync<SshProxyException>(() => proxy.To("host.example")(default).AsTask().WaitAsync(Patience));
        await serving.WaitAsync(Patience);
        Assert.Throws<ArgumentException>(() => proxy.To("a\r\nb"));
    }

    private static async Task ThroughAsync(SshdFixture sshd, SshProxy proxy, string host)
    {
        using ISigningKey key = await sshd.ReadUserKeyAsync();
        SshClientSettings settings = sshd.Settings(key) with { OpenTransport = proxy.To(host, sshd.Port) };
        await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
        Assert.Equal("through\n", (await connection.RunAsync("echo through")).StandardOutput);
    }

    private static async Task Listening(int port)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, port);
                return;
            }
            catch (SocketException) when (attempt < 200)
            {
                await Task.Delay(100);
            }
        }
    }

    private static Process Start(string program, string[] arguments)
    {
        var start = new ProcessStartInfo(program, arguments) { UseShellExecute = false };
        start.Environment.Remove("SSH_AUTH_SOCK");
        return Process.Start(start)!;
    }

    private static string Run(string program, string[] arguments)
    {
        // Older releases of ssh-keygen (9.6, for one) cannot read every PEM key file, so the pinned one is used where it is set.
        if (program == "ssh-keygen" && Environment.GetEnvironmentVariable("ONESSH_OPENSSH") is { Length: > 0 } openSsh)
        {
            program = Path.Combine(openSsh, "bin", "ssh-keygen");
        }

        var start = new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true, RedirectStandardError = true };
        Process process;
        try
        {
            process = Process.Start(start)!;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Assert.Skip($"{program} is not installed.");
            throw;
        }

        using (process)
        {
            Task<string> error = process.StandardError.ReadToEndAsync();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, error.Result);
            return output;
        }
    }

    private static void Restrict(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static SshPublicKey PublicKeyOf(string path, string passphrase)
    {
        string[] fields = Run("ssh-keygen", ["-y", "-P", passphrase, "-f", path]).Split(' ', StringSplitOptions.TrimEntries);
        return SshPublicKey.Parse(Convert.FromBase64String(fields[1]));
    }

    private sealed class Recorder : ISshAuditSink
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<SshAuditEvent> _events = new();

        public IReadOnlyCollection<SshAuditEvent> Events => _events;

        public void Record(SshAuditEvent auditEvent) => _events.Enqueue(auditEvent);
    }
}
