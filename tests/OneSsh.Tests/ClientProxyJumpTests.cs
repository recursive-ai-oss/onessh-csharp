using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary><c>ProxyJump</c> through OpenSSH servers, each with its own host key, user key and configuration block.</summary>
public class ClientProxyJumpTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    // A block for a server, with that server's key only. Its host key goes into the home's known_hosts.
    private static string Block(string name, SshdFixture server, SshdFixture home, string extra = "")
    {
        if (server != home)
        {
            File.AppendAllText(home.KnownHosts, File.ReadAllText(server.KnownHosts));
        }

        return $"Host {name}\n HostName 127.0.0.1\n Port {server.Port}\n IdentityFile {server.UserKey}\n{extra}";
    }

    private static SshEnvironment Configure(SshdFixture home, string text) => Configure(home.Home, text);

    private static SshEnvironment Configure(string home, string text)
    {
        string path = Path.Combine(Directory.CreateDirectory(Path.Combine(home, ".ssh")).FullName, "config");
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        var variables = new Dictionary<string, string> { ["HOME"] = home, ["USER"] = System.Environment.UserName };
        return new SshEnvironment(name => variables.GetValueOrDefault(name), () => [], Path.Combine(home, "etc"));
    }

    private static async Task<string> EchoAsync(SshEnvironment environment, string destination)
    {
        await using SshConnection connection = await Ssh.ConnectAsync(destination, environment, null, default).WaitAsync(Patience);
        return (await connection.RunAsync("printf ok").WaitAsync(Patience)).StandardOutput;
    }

    private static string Fingerprint(SshdFixture server) =>
        SshPublicKey.ParseAuthorizedKey(File.ReadAllText(server.UserKey + ".pub").Trim()).Fingerprint;

    [Theory]
    [InlineData(" ProxyJump first,second\n", "")]
    [InlineData(" ProxyJump second\n", " ProxyJump first\n")]
    public async Task EachHopUsesItsOwnBlockAndKey(string target, string second)
    {
        await using SshdFixture a = await SshdFixture.StartAsync();
        await using SshdFixture b = await SshdFixture.StartAsync();
        await using SshdFixture c = await SshdFixture.StartAsync();

        // What concerns a session or a forwarding is not asked of a jump host.
        SshEnvironment environment = Configure(a,
            Block("first", a, a, " LocalForward 8080 localhost:80\n RemoteCommand uptime\n")
            + Block("second", b, a, second)
            + Block("target", c, a, target));

        Assert.Equal("ok", await EchoAsync(environment, "target"));

        foreach ((SshdFixture server, SshdFixture[] others) in new[] { (a, new[] { b, c }), (b, [a, c]), (c, [a, b]) })
        {
            Assert.Contains("Accepted publickey", server.Log, StringComparison.Ordinal);
            Assert.All(others, other => Assert.DoesNotContain(Fingerprint(other), server.Log, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task TheFirstHopMayBeReachedThroughAProxyCommandAndLaterOnesIgnoreTheirs()
    {
        await using SshdFixture a = await SshdFixture.StartAsync();
        await using SshdFixture b = await SshdFixture.StartAsync();
        await using SshdFixture c = await SshdFixture.StartAsync();
        SshEnvironment environment = Configure(a,
            Block("first", a, a, $" ProxyCommand {a.InetdCommand}\n")
            + Block("second", b, a, " ProxyCommand false\n")
            + Block("target", c, a, " ProxyJump first,second\n"));

        Assert.Equal("ok", await EchoAsync(environment, "target"));
    }

    [Fact]
    public async Task AFailedHopSaysWhichAndWhy()
    {
        await using SshdFixture a = await SshdFixture.StartAsync();
        SshdFixture.KeyGen("-p", "-P", "", "-N", "a passphrase", "-f", a.UserKey);
        SshEnvironment environment = Configure(a, Block("first", a, a) + "Host target\n HostName 192.0.2.1\n ProxyJump first\n");

        SshJumpHostException failure = await Assert.ThrowsAsync<SshJumpHostException>(() => EchoAsync(environment, "target"));

        SshAuthenticationException why = Assert.IsType<SshAuthenticationException>(failure.InnerException);
        Assert.Contains("passphrase", why.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Host *\n ProxyJump bastion\n")]
    [InlineData("Host target\n ProxyJump x;>MARK\n")]
    [InlineData("Host target\n ProxyJump u;>MARK@first\nHost first\n ProxyCommand echo %r\n")]
    [InlineData("Host target\n ProxyJump first\nHost first\n HostName x;>MARK\n ProxyCommand echo %h\n")]
    public async Task LoopsAndNamesAShellWouldActOnAreRefused(string text)
    {
        string home = Directory.CreateTempSubdirectory("onessh-home-").FullName;
        try
        {
            string mark = Path.Combine(home, "mark");
            SshEnvironment environment = Configure(home, text.Replace("MARK", mark, StringComparison.Ordinal));

            await Assert.ThrowsAsync<SshConfigurationException>(() => EchoAsync(environment, "target"));

            Assert.False(File.Exists(mark));
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }
}
