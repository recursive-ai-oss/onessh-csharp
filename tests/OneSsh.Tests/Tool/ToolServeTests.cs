using System.Diagnostics;
using System.Net;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Cli;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests.Tool;

public class ToolServeTests
{
    [Theory]
    [InlineData("host_key", UnixFileMode.GroupRead)]
    [InlineData("host_key", UnixFileMode.OtherWrite)]
    [InlineData(".", UnixFileMode.GroupWrite)]
    public async Task ServeRefusesAHostKeyThatOthersCouldReadOrReplace(string what, UnixFileMode more)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix file ownership.");
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        Directory.CreateDirectory(rig.PathOf("keys"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        SshHostKey.LoadOrCreate(rig.PathOf("keys/host_key")).Dispose();
        string changed = rig.PathOf("keys/" + what);
        SetMode(changed, File.GetUnixFileMode(changed) | more);

        (int status, _, string error) = await rig.RunAsync(
            ["serve", "--authorized-keys", rig.PathOf("authorized_keys"), "--listen", "127.0.0.1:0", "--exec", "--host-key", rig.PathOf("keys/host_key")]);
        Assert.NotEqual(0, status);
        Assert.Contains(more == UnixFileMode.GroupWrite ? "chmod go-w" : "chmod 600", error);
    }

    [Fact]
    public async Task ServeRefusesKeysThatOthersCouldChange()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix file ownership.");
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        await using ToolRig rig = await ToolRig.StartAsync();
        string folder = rig.PathOf("keys");
        Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string file = rig.PathOf("keys/authorized_keys");
        rig.Secret("keys/authorized_keys", "# none\n");
        int me = TrustedFile.UserId;
        Assert.Null(TrustedFile.Problem(file, rig.Directory, me, out _));

        // Another user's file, as far as the check can tell.
        Assert.Contains("belongs to another user", TrustedFile.Problem(file, rig.Directory, me + 1, out _));

        UnixFileMode shared = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupWrite;
        SetMode(folder, shared);
        string? problem = TrustedFile.Problem(file, rig.Directory, me, out _);
        Assert.Contains("chmod go-w", problem);
        Assert.Contains("keys", problem);

        // Through a link, what counts is where it leads.
        File.CreateSymbolicLink(rig.PathOf("linked"), file);
        Assert.NotNull(TrustedFile.Problem(rig.PathOf("linked"), rig.Directory, me, out string resolved));
        Assert.EndsWith("keys/authorized_keys", resolved);

        (int status, _, string error) = await rig.RunAsync(["serve", "--authorized-keys", file, "--listen", "127.0.0.1:0", "--exec"]);
        Assert.NotEqual(0, status);
        Assert.Contains("chmod go-w", error);
    }

    [Fact]
    public async Task ServeRefusesRevokedKeys()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Runs a POSIX shell.");
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        string revoked = rig.PathOf("revoked");
        File.WriteAllText(revoked, "");
        SetMode(revoked, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        await using var server = await Served.StartAsync(
            rig, ["serve", "--authorized-keys", rig.PathOf("authorized_keys"), "--listen", "127.0.0.1:0", "--exec", "--revoked-keys", revoked]);
        await using (await server.ConnectAsync(Environment.UserName))
        {
        }

        // A list that others can rewrite could be emptied by them: no key logs in, and no server starts on it.
        SetMode(revoked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
        await Assert.ThrowsAsync<SshAuthenticationException>(() => server.ConnectAsync(Environment.UserName));
        var refused = await rig.RunAsync(
            ["serve", "--authorized-keys", rig.PathOf("authorized_keys"), "--listen", "127.0.0.1:0", "--exec", "--revoked-keys", revoked]);
        Assert.Equal(255, refused.Status);
        Assert.Contains("chmod go-w", refused.Error, StringComparison.Ordinal);
        SetMode(revoked, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        await using (await server.ConnectAsync(Environment.UserName))
        {
        }

        File.Copy(rig.PathOf("authorized_keys"), revoked, overwrite: true);
        await Assert.ThrowsAsync<SshAuthenticationException>(() => server.ConnectAsync(Environment.UserName));
        File.Delete(revoked);
        await Assert.ThrowsAsync<SshAuthenticationException>(() => server.ConnectAsync(Environment.UserName));
    }

    [Fact]
    public async Task ServeLetsItsUsersKeyDoWhatIsGrantedAndNoMore()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Runs a POSIX shell.");
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        string[] serve = ["serve", "--authorized-keys", rig.PathOf("authorized_keys"), "--listen", "127.0.0.1:0"];

        string fingerprint;
        await using (var server = await Served.StartAsync(rig, [.. serve, "--exec"]))
        {
            fingerprint = server.Fingerprint;
            await using (SshConnection mine = await server.ConnectAsync(Environment.UserName))
            {
                Assert.Equal("served", (await mine.RunAsync("printf served")).StandardOutput);
                await Assert.ThrowsAsync<SshRequestRefusedException>(() => mine.OpenShellAsync());
                await Assert.ThrowsAsync<SshChannelOpenException>(() => mine.OpenTcpAsync("127.0.0.1", rig.Port));
            }

            // The key is right and the name is not this user's.
            await Assert.ThrowsAsync<SshAuthenticationException>(() => server.ConnectAsync("someone-else"));
        }

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(rig.PathOf(".config/onessh/ssh_host_ed25519_key")));
        }

        await using (var server = await Served.StartAsync(rig, [.. serve, "--permit-open", $"127.0.0.1:{rig.Port}"]))
        {
            Assert.Equal(fingerprint, server.Fingerprint);
            await using SshConnection mine = await server.ConnectAsync(Environment.UserName);
            await Assert.ThrowsAsync<SshChannelOpenException>(() => mine.RunAsync("true"));
            await using var tunnel = await mine.OpenTcpAsync("127.0.0.1", rig.Port);
            await Assert.ThrowsAsync<SshChannelOpenException>(() => mine.OpenTcpAsync("127.0.0.1", server.Port));
        }
    }

    [Fact]
    public async Task ServeCopiesFilesUnderItsScpRootAndNowhereElse()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The built-in scp server is for Linux and macOS.");
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        Directory.CreateDirectory(rig.PathOf("shared"));
        File.WriteAllText(rig.PathOf("local"), "payload");
        string[] serve =
            ["serve", "--authorized-keys", rig.PathOf("authorized_keys"), "--listen", "127.0.0.1:0", "--scp", rig.PathOf("shared")];

        await using (var server = await Served.StartAsync(rig, serve))
        {
            await using SshConnection mine = await server.ConnectAsync(Environment.UserName);
            await mine.UploadAsync(rig.PathOf("local"), "up");
            Assert.Equal("payload", File.ReadAllText(rig.PathOf("shared/up")));
            await mine.DownloadAsync("/up", rig.PathOf("back"));
            Assert.Equal("payload", File.ReadAllText(rig.PathOf("back")));
            await Assert.ThrowsAsync<SshScpException>(() => mine.UploadAsync(rig.PathOf("local"), "../outside"));
            Assert.False(File.Exists(rig.PathOf("outside")));
            await Assert.ThrowsAnyAsync<SshException>(() => mine.RunAsync("true"));
        }

        await using (var server = await Served.StartAsync(rig, [.. serve, "--scp-read-only"]))
        {
            await using SshConnection mine = await server.ConnectAsync(Environment.UserName);
            await mine.DownloadAsync("up", rig.PathOf("again"));
            await Assert.ThrowsAnyAsync<SshException>(() => mine.UploadAsync(rig.PathOf("local"), "denied"));
            Assert.False(File.Exists(rig.PathOf("shared/denied")));
        }

        string keys = rig.PathOf("authorized_keys");
        Assert.Contains("no directory", (await rig.RunAsync(["serve", "--authorized-keys", keys, "--scp", rig.PathOf("none")])).Error, StringComparison.Ordinal);
        Assert.Contains("--scp-read-only", (await rig.RunAsync(["serve", "--authorized-keys", keys, "--exec", "--scp-read-only"])).Error, StringComparison.Ordinal);

        await using var wide = await Served.StartAsync(rig, [.. serve[..^1], rig.Directory]);
        Assert.Contains(wide.Said, l => l.Contains("who may log in", StringComparison.Ordinal));
        Assert.Contains(wide.Said, l => l.Contains("host key", StringComparison.Ordinal) && l.Contains("warning", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AServerStartedToIgnoreHangupsGoesOnServing()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "There is no hangup signal.");
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();

        await using var server = await Served.StartAsync(
            rig, ["serve", "--authorized-keys", rig.PathOf("authorized_keys"), "--listen", "127.0.0.1:0", "--exec"], ignoringHangup: true);
        using (Process kill = Process.Start("/bin/kill", ["-HUP", server.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture)]))
        {
            await kill.WaitForExitAsync();
        }

        await Task.Delay(500);
        await using SshConnection mine = await server.ConnectAsync(Environment.UserName);
        Assert.Equal("still", (await mine.RunAsync("printf still")).StandardOutput);
    }

    [Fact]
    public async Task ServeRefusesToStartWithoutSomethingToGrantOrWithKeysOthersCanWrite()
    {
        await using ToolRig rig = await ToolRig.StartAsync();
        rig.AddKey();
        string keys = rig.PathOf("authorized_keys");

        Assert.Equal(255, (await rig.RunAsync(["serve", "--exec"])).Status);
        Assert.Contains("Nothing is granted", (await rig.RunAsync(["serve", "--authorized-keys", keys])).Error, StringComparison.Ordinal);
        Assert.Equal(255, (await rig.RunAsync(["serve", "--authorized-keys", rig.PathOf("missing"), "--exec"])).Status);
        if (!OperatingSystem.IsWindows())
        {
            SetMode(keys, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherWrite);
            Assert.Contains("chmod", (await rig.RunAsync(["serve", "--authorized-keys", keys, "--exec"])).Error, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("127.0.0.1", "127.0.0.1:2222")]
    [InlineData("localhost:22", "127.0.0.1:22")]
    [InlineData("::1", "[::1]:2222")]
    [InlineData("[::1]:0", "[::1]:0")]
    [InlineData("0.0.0.0:2200", "0.0.0.0:2200")]
    public void ListenAddressesAreRead(string given, string meant) => Assert.Equal(IPEndPoint.Parse(meant), ServeCommand.Endpoint(given));

    [Fact]
    public void ForwardGrantsAreRead()
    {
        Assert.Equal(new SshForwardRule("db", 5432), ServeCommand.Rule("db:5432", hostRequired: true));
        Assert.Equal(new SshForwardRule("::1", null), ServeCommand.Rule("[::1]:*", hostRequired: true));
        Assert.Equal(new SshForwardRule("*", 8080), ServeCommand.Rule("8080", hostRequired: false));
        Assert.Throws<UsageException>(() => ServeCommand.Rule("8080", hostRequired: true));
        Assert.Throws<UsageException>(() => ServeCommand.Rule("::1:80", hostRequired: true));
        Assert.Throws<UsageException>(() => ServeCommand.Endpoint("example.com:22"));
    }

    private static void SetMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }
    }

    private sealed class Served : IAsyncDisposable
    {
        private readonly Process _process;
        private readonly ToolRig _rig;

        private Served(ToolRig rig, Process process, int port, string fingerprint)
        {
            _rig = rig;
            _process = process;
            Port = port;
            Fingerprint = fingerprint;
        }

        public int Port { get; }

        public string Fingerprint { get; }

        /// <summary>What it said before it listened.</summary>
        public List<string> Said { get; } = [];

        public int ProcessId => _process.Id;

        public static async Task<Served> StartAsync(ToolRig rig, string[] args, bool ignoringHangup = false)
        {
            Process process = rig.Start(args, agentSocket: null, ignoringHangup);
            var said = new List<string>();
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            string? fingerprint = null;
            while (await process.StandardError.ReadLineAsync(limit.Token) is { } line)
            {
                said.Add(line);
                if (line.StartsWith("Host key ", StringComparison.Ordinal))
                {
                    fingerprint = line.Split(' ')[2];
                }
                else if (line.StartsWith("Listening on ", StringComparison.Ordinal))
                {
                    int port = IPEndPoint.Parse(line.Split(' ')[2]).Port;

                    // The audit log must be read, or a full pipe would stop the server.
                    _ = process.StandardError.ReadToEndAsync(CancellationToken.None);
                    var served = new Served(rig, process, port, fingerprint!);
                    served.Said.AddRange(said);
                    return served;
                }
            }

            throw new InvalidOperationException("The server did not start.");
        }

        public Task<SshConnection> ConnectAsync(string user) => SshConnection.ConnectAsync(new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = Port,
            UserName = user,
            Credentials = [SshCredential.Key(SshKeyFile.Read(File.ReadAllBytes(_rig.PathOf(".ssh/id_ed25519"))))],
            HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(Fingerprint),
        });

        public async ValueTask DisposeAsync()
        {
            _process.Kill(entireProcessTree: true);
            await _process.WaitForExitAsync();
            _process.Dispose();
        }
    }
}
