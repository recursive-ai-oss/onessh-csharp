using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Keys;
using System.Security.Cryptography;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>What the one-line calls do with <c>ssh_config</c>, against OpenSSH's <c>sshd</c> where a connection is made.</summary>
public class ClientConfigTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    // A home of the test's own; the machine's ssh_config is left out.
    private static SshEnvironment Environment(string home, params (string Name, string Value)[] variables)
    {
        var all = new Dictionary<string, string> { ["HOME"] = home, ["USER"] = System.Environment.UserName };
        foreach ((string name, string value) in variables)
        {
            all[name] = value;
        }

        return new SshEnvironment(name => all.GetValueOrDefault(name), () => all.Keys, Path.Combine(home, "etc"));
    }

    private static void Configure(string home, string text)
    {
        string path = Path.Combine(Directory.CreateDirectory(Path.Combine(home, ".ssh")).FullName, "config");
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static async Task<SshResult> RunAsync(SshEnvironment environment, string destination, string command)
    {
        await using SshConnection connection = await Ssh.ConnectAsync(destination, environment, command, default).WaitAsync(Patience);
        return await connection.RunAsync(command).WaitAsync(Patience);
    }

    [Fact]
    public async Task AnAliasConnectsToWhatItsBlockNames()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("AcceptEnv LANG LC_* GIVEN\nLogLevel DEBUG1");
        string work = Path.Combine(sshd.Home, ".ssh", "work");
        File.Move(sshd.UserKey, work);

        // The host key is on file under the alias only, with no port.
        string[] line = File.ReadAllText(sshd.KnownHosts).Split(' ');
        File.WriteAllText(sshd.KnownHosts, $"the-name {line[1]} {line[2]}");
        Configure(sshd.Home, $"""
            Host box
                HostName 127.0.0.1
                Port {sshd.Port}
                User {System.Environment.UserName}
                IdentityFile ~/.ssh/work
                HostKeyAlias the-name
                Ciphers aes256-gcm@openssh.com
                KexAlgorithms ecdh-sha2-nistp384
                SendEnv LC_*
                SetEnv GIVEN=by-the-file
                ServerAliveInterval 1
                RekeyLimit 64K 1h
                AddressFamily inet
                BindAddress 127.0.0.1
                ConnectTimeout 20
                Match command "printf*"
                    SetEnv GIVEN=ignored-because-first-wins
            """);
        SshEnvironment environment = Environment(sshd.Home, ("LC_ONESSH", "sent"), ("OTHER", "kept"));

        SshResult result = await RunAsync(environment, "box", "printf '%s %s %s' \"$GIVEN\" \"$LC_ONESSH\" \"$OTHER\"; head -c 300000 /dev/zero | wc -c");

        Assert.Equal("by-the-file sent 300000\n", result.EnsureSuccess().StandardOutput);
        Assert.Contains("cipher: aes256-gcm@openssh.com", sshd.Log, StringComparison.Ordinal);
        Assert.Contains("algorithm: ecdh-sha2-nistp384", sshd.Log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AUserAndPortInTheDestinationWinOverTheFile()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        Configure(sshd.Home, "Host 127.0.0.1\n User nobody-here\n Port 1\n");

        SshResult result = await RunAsync(Environment(sshd.Home), $"ssh://{System.Environment.UserName}@127.0.0.1:{sshd.Port}", "printf ok");

        Assert.Equal("ok", result.StandardOutput);
    }

    [Theory]
    [InlineData("accept-new")]
    [InlineData("no")]
    public async Task ANewKeyIsRecordedWhenTheFileAsksAndAChangedOneIsStillRefused(string checking)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        File.Delete(sshd.KnownHosts);
        Configure(sshd.Home, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n HashKnownHosts yes\n StrictHostKeyChecking {checking}\n");
        SshEnvironment environment = Environment(sshd.Home);

        Assert.Equal("ok", (await RunAsync(environment, "box", "printf ok")).StandardOutput);

        string recorded = File.ReadAllText(sshd.KnownHosts);
        Assert.StartsWith("|1|", recorded, StringComparison.Ordinal);

        // The same name with another key.
        string other = File.ReadAllText(sshd.UserKey + ".pub");
        File.WriteAllText(sshd.KnownHosts, $"[127.0.0.1]:{sshd.Port} {other}");
        await Assert.ThrowsAsync<SshHostKeyMismatchException>(() => Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience));
    }

    [Fact]
    public async Task AnUnknownKeyIsRefusedByDefaultAndAcceptedWithoutARecordForDevNull()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        File.Delete(sshd.KnownHosts);
        string block = $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n";
        Configure(sshd.Home, block);
        SshEnvironment environment = Environment(sshd.Home);

        await Assert.ThrowsAsync<SshHostKeyUnknownException>(() => Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience));

        foreach (string files in new[] { "/dev/null", "none" })
        {
            Configure(sshd.Home, block + $" UserKnownHostsFile {files}\n StrictHostKeyChecking no\n");
            Assert.Equal("ok", (await RunAsync(environment, "box", "printf ok")).StandardOutput);
        }

        Assert.False(File.Exists(sshd.KnownHosts));
    }

    // Against our own server, so that it runs where there is no OpenSSH.
    [Fact]
    public async Task RequiredRsaSizeAppliesToTheHostKeyAndToOurOwnKeys()
    {
        string home = Directory.CreateTempSubdirectory("onessh-rsa-").FullName;
        try
        {
            string ssh = Directory.CreateDirectory(Path.Combine(home, ".ssh")).FullName;
            string knownHosts = Path.Combine(ssh, "known_hosts");

            // The user's only key is an RSA key of 2048 bits.
            using var userRsa = RSA.Create(2048);
            using PrivateKeyInfo userInfo = PrivateKeyInfo.FromAsymmetricAlgorithm(userRsa);
            string userKey = Path.Combine(ssh, "id_rsa");
            File.WriteAllText(userKey, SshPrivateKey.Create(userInfo, "test user key", default).ToPem());
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(userKey, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            string authorizedKeys = Path.Combine(home, "authorized_keys");
            File.WriteAllText(authorizedKeys, $"ssh-rsa {Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(PublicKeyInfo.Parse(userRsa.ExportSubjectPublicKeyInfo())).Blob.Span)}\n");

            using ISigningKey ed25519 = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
            using ISigningKey rsa = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
            await using SshServerListener server = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
            {
                HostKeys = [new SshHostKey(ed25519), new SshHostKey(rsa)],
                Authenticator = SshAuthenticators.AuthorizedKeys(authorizedKeys),
                Policy = new SshSessionPolicy { AllowExec = true },
                Exec = async (session, token) =>
                {
                    await session.StandardOutput.WriteAsync("ok"u8.ToArray(), token);
                    return 0;
                },
            });

            string block = $"Host box\n HostName 127.0.0.1\n Port {server.LocalEndPoint.Port}\n StrictHostKeyChecking accept-new\n";
            const string RsaHostKey = " HostKeyAlgorithms rsa-sha2-512\n";
            SshEnvironment environment = Environment(home);

            Configure(home, block + RsaHostKey + " RequiredRSASize 3072\n");
            SshHostKeyTooSmallException small = await Assert.ThrowsAsync<SshHostKeyTooSmallException>(() =>
                Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience));
            Assert.Equal((3072, 2048), (small.RequiredBits, small.HostKey.KeySizeBits));
            Assert.False(File.Exists(knownHosts));

            // With the Ed25519 host key, the user key is what is too small.
            Configure(home, block + " RequiredRSASize 3072\n");
            SshAuthenticationException ignored = await Assert.ThrowsAsync<SshAuthenticationException>(() =>
                Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience));
            Assert.Contains("under 3072 bits", ignored.Message, StringComparison.Ordinal);

            File.Delete(knownHosts);
            Configure(home, block + RsaHostKey + " RequiredRSASize 2048\n");
            Assert.Equal("ok", (await RunAsync(environment, "box", "printf ok")).StandardOutput);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Fact]
    public async Task AProxyCommandCarriesTheConnectionAndEndsWithIt()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string pid = Path.Combine(sshd.Directory, "proxy.pid");
        string names = Path.Combine(sshd.Directory, "proxy.names");

        // sshd -i serves one connection on its standard input and output: no socket anywhere.
        Configure(sshd.Home, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n ProxyCommand /bin/sh -c 'echo %h %p %r > {names}; echo $$ > {pid}; exec {sshd.InetdCommand}'\n");
        SshEnvironment environment = Environment(sshd.Home);

        SshConnection connection = await Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience);
        int process;
        await using (connection)
        {
            Assert.Equal("ok", (await connection.RunAsync("printf ok").WaitAsync(Patience)).StandardOutput);
            Assert.Equal($"127.0.0.1 {sshd.Port} {System.Environment.UserName}\n", File.ReadAllText(names));
            process = int.Parse(File.ReadAllText(pid), System.Globalization.CultureInfo.InvariantCulture);
            Assert.True(IsRunning(process));
        }

        for (int wait = 0; IsRunning(process); wait++)
        {
            Assert.True(wait < 500, "the proxy command outlived the connection");
            await Task.Delay(20);
        }
    }

    // A process that has exited but is not reaped yet no longer runs.
    private static bool IsRunning(int process) =>
        File.Exists($"/proc/{process}/stat") && !File.ReadAllText($"/proc/{process}/stat").Contains(") Z ", StringComparison.Ordinal);

    [Fact]
    public async Task AProxyCommandThatFailsFailsTheConnection()
    {
        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        try
        {
            Configure(home, "Host box\n ProxyCommand false\n");

            Exception failure = await Assert.ThrowsAnyAsync<Exception>(() =>
                Ssh.ConnectAsync("box", Environment(home), null, default).WaitAsync(Patience));

            Assert.True(failure is SshException or IOException, failure.ToString());
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Theory]
    [InlineData("HostName x;>MARK\n ProxyCommand echo %h")]
    [InlineData("User x;>MARK\n ProxyCommand echo %r")]
    public async Task ANameAShellWouldActOnNeverReachesTheProxyCommand(string lines)
    {
        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        try
        {
            string mark = Path.Combine(home, "mark");
            Configure(home, $"Host box\n {lines.Replace("MARK", mark, StringComparison.Ordinal)}\n");

            SshConfigurationException failure = await Assert.ThrowsAsync<SshConfigurationException>(() =>
                Ssh.ConnectAsync("box", Environment(home), null, default).WaitAsync(Patience));

            Assert.Equal("proxycommand", failure.Keyword);
            Assert.False(File.Exists(mark));
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Fact]
    public async Task TheFilesForwardingsCarryTrafficWhileTheConnectionLasts()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        int local = FreePort(), dynamic = FreePort(), remote = FreePort(), socks = FreePort();
        Configure(sshd.Home, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n"
            + $" LocalForward {local} 127.0.0.1:{sshd.Port}\n DynamicForward 127.0.0.1:{dynamic}\n RemoteForward {remote} 127.0.0.1:{sshd.Port}\n RemoteForward {socks}\n");
        SshEnvironment environment = Environment(sshd.Home);

        await using (SshConnection connection = await Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience))
        {
            Assert.StartsWith("SSH-2.0-", await BannerAsync(local), StringComparison.Ordinal);
            using var proxy = new TcpClient();
            await proxy.ConnectAsync(IPAddress.Loopback, dynamic);

            // The server's port leads back here: bash reads what it says.
            SshResult back = await connection.RunAsync($"bash -c 'exec 3<>/dev/tcp/127.0.0.1/{remote}; head -c 8 <&3'").WaitAsync(Patience);
            Assert.Equal("SSH-2.0-", back.StandardOutput);

            // A RemoteForward with a port alone: the greeting of a SOCKS5 proxy, on the server, is answered from here.
            SshResult greeted = await connection.RunAsync($"bash -c 'exec 3<>/dev/tcp/127.0.0.1/{socks}; printf \"\\5\\1\\0\" >&3; head -c 2 <&3 | od -An -tx1'").WaitAsync(Patience);
            Assert.Equal("05 00", greeted.StandardOutput.Trim());

            // A second connection finds the local ports taken and goes on, as ssh does.
            Assert.Equal("ok", (await RunAsync(environment, "box", "printf ok")).StandardOutput);
            File.AppendAllText(Path.Combine(sshd.Home, ".ssh", "config"), " ExitOnForwardFailure yes\n");
            SshConfigurationException failure = await Assert.ThrowsAsync<SshConfigurationException>(() =>
                Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience));
            Assert.Equal("localforward", failure.Keyword);
        }

        for (int wait = 0; ; wait++)
        {
            try
            {
                using var after = new TcpClient();
                await after.ConnectAsync(IPAddress.Loopback, local);
            }
            catch (SocketException)
            {
                break;
            }

            Assert.True(wait < 500, "the forwarding outlived the connection");
            await Task.Delay(20);
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task<string> BannerAsync(int port)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        var banner = new byte[8];
        await client.GetStream().ReadExactlyAsync(banner).AsTask().WaitAsync(Patience);
        return System.Text.Encoding.ASCII.GetString(banner);
    }

    [Fact]
    public async Task PublicKeyAuthenticationTurnedOffSaysWhere()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        Configure(sshd.Home, "PubkeyAuthentication no\n");

        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(() =>
            Ssh.ConnectAsync($"ssh://127.0.0.1:{sshd.Port}", Environment(sshd.Home), null, default).WaitAsync(Patience));

        Assert.Contains("config line 1", failure.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("RemoteForward /tmp/proxy", "remoteforward")]
    [InlineData("RemoteForward 0 localhost:80", "remoteforward")]
    [InlineData("Tunnel yes", "tunnel")]
    [InlineData("PubkeyAuthentication unbound", "pubkeyauthentication")]
    public async Task WhatCannotBeHonouredIsAnErrorNamingTheLine(string lines, string keyword)
    {
        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        try
        {
            Configure(home, "Host box\n HostName 192.0.2.1\n " + lines + "\n");

            SshConfigurationException failure = await Assert.ThrowsAsync<SshConfigurationException>(() =>
                Ssh.ConnectAsync("box", Environment(home), null, default).WaitAsync(Patience));

            Assert.Equal(keyword, failure.Keyword);
            Assert.Equal(Path.Combine(home, ".ssh", "config"), failure.FileName);
            Assert.Equal(3 + lines.Count(c => c == '\n'), failure.Line);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Fact]
    public async Task AFileOthersCanWriteIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Ownership is checked on Unix.");
            return;
        }

        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        try
        {
            Configure(home, "Host *\n");
            File.SetUnixFileMode(Path.Combine(home, ".ssh", "config"), UnixFileMode.UserRead | UnixFileMode.OtherWrite);

            await Assert.ThrowsAsync<SshConfigurationException>(() =>
                Ssh.ConnectAsync("192.0.2.1", Environment(home), null, default).WaitAsync(Patience));
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Fact]
    public async Task ConnectTimeoutCoversAServerThatNeverSpeaks()
    {
        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        try
        {
            Configure(home, $"Host box\n HostName 127.0.0.1\n Port {((IPEndPoint)silent.LocalEndpoint).Port}\n ConnectTimeout 1\n");

            TimeoutException failure = await Assert.ThrowsAsync<TimeoutException>(() =>
                Ssh.ConnectAsync("box", Environment(home), null, default).WaitAsync(Patience));

            Assert.Contains("ConnectTimeout", failure.Message, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }
}
