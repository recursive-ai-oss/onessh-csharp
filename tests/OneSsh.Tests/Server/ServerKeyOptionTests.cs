using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal;

namespace OneSsh.Tests.Server;

/// <summary>Each <c>authorized_keys</c> option through a real login by <c>ssh</c>.</summary>
[Collection(nameof(ServerProcessTests))]
public sealed class ServerKeyOptionTests : IDisposable
{
    private static readonly SshSessionPolicy Full = new()
    {
        AllowExec = true,
        AllowShell = true,
        AllowPty = true,
        AcceptEnvironment = ["FOO"],
        LocalForwarding = [new SshForwardRule("*", null)],
        RemoteForwarding = [new SshForwardRule("*", null)],
    };

    private readonly SshRig _rig = new();

    public void Dispose() => _rig.Dispose();

    private Task<SshServerListener> Listen(string keyLines)
    {
        File.WriteAllText(_rig.PathOf("authorized_keys"), keyLines);
        return SshRig.ListenAsync(_rig.Settings(Full).WithProcesses(new SshProcessBackend(new SshProcessBackendOptions { Shell = "/bin/sh" })));
    }

    private string UserKey => File.ReadAllText(_rig.PathOf("user.pub"));

    private Task<SshServerListener> ListenWith(string options) => Listen(options.Length == 0 ? UserKey : options + " " + UserKey);

    private async Task<bool> LogsIn(int port, params string[] options)
    {
        SshRig.Ran ran = await _rig.RunAsync(port, options, "echo in");
        Assert.True(ran.Code is 0 or 255, ran.Log);
        return ran.Output == "in\n";
    }

    [Theory]
    [InlineData("from=\"127.0.0.1\"", true)]
    [InlineData("from=\"127.0.0.0/8\"", true)]
    [InlineData("from=\"192.0.2.1\"", false)]
    [InlineData("from=\"!127.0.0.1,*\"", false)]
    [InlineData("expiry-time=\"20991231\"", true)]
    [InlineData("expiry-time=\"20010101\"", false)]
    [InlineData("no-user-rc,user-rc,no-X11-forwarding,X11-forwarding,tunnel=\"1\"", true)]
    [InlineData("NO-PTY,Restrict", true)]
    [InlineData("frobnicate", false)]
    [InlineData("restrict,frobnicate=\"x\"", false)]
    public async Task AConditionOrAnUnknownOptionDecidesTheLogin(string options, bool accepted)
    {
        await using SshServerListener listener = await ListenWith(options);
        Assert.Equal(accepted, await LogsIn(listener.LocalEndPoint.Port));
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("restrict", false)]
    [InlineData("no-pty", false)]
    [InlineData("restrict,pty", true)]
    [InlineData("pty,restrict", false)]
    [InlineData("no-pty,pty", true)]
    public async Task ATerminalFollowsTheOptions(string options, bool allowed)
    {
        await using SshServerListener listener = await ListenWith(options);
        SshRig.Ran ran = await _rig.RunAsync(listener.LocalEndPoint.Port, ["-tt"], "tty");
        Assert.True(ran.Output.Contains("/dev/", StringComparison.Ordinal) == allowed, ran.Output + ran.Log);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("restrict", false)]
    [InlineData("no-port-forwarding", false)]
    [InlineData("restrict,port-forwarding", true)]
    [InlineData("no-port-forwarding,port-forwarding", true)]
    [InlineData("permitopen=\"127.0.0.1:{0}\"", true)]
    [InlineData("permitopen=\"127.0.0.1:*\"", true)]
    [InlineData("permitopen=\"127.0.0.1:1\"", false)]
    [InlineData("permitopen=\"192.0.2.1:{0}\"", false)]
    [InlineData("restrict,permitopen=\"127.0.0.1:{0}\"", false)]
    [InlineData("restrict,port-forwarding,permitopen=\"127.0.0.1:{0}\"", true)]
    public async Task ADestinationFollowsTheOptions(string options, bool allowed)
    {
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.Start();
        int destination = ((IPEndPoint)target.LocalEndpoint).Port;
        await using SshServerListener listener = await ListenWith(string.Format(System.Globalization.CultureInfo.InvariantCulture, options, destination));
        SshRig.Client client = _rig.Start(listener.LocalEndPoint.Port, ["-W", $"127.0.0.1:{destination}"]);
        if (allowed)
        {
            using Socket far = await target.AcceptSocketAsync().WaitAsync(Servers.Patience);
            far.Shutdown(SocketShutdown.Send);
            client.Process.StandardInput.Close();
            Assert.Equal(0, (await client.ExitAsync()).Code);
        }
        else
        {
            Assert.Contains("administratively prohibited", (await client.ExitAsync()).Log);
            Assert.False(target.Pending());
        }
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("restrict", false)]
    [InlineData("no-port-forwarding", false)]
    [InlineData("permitlisten=\"localhost:{0}\"", true)]
    [InlineData("permitlisten=\"{0}\"", true)]
    [InlineData("permitlisten=\"localhost:1\"", false)]
    [InlineData("permitlisten=\"example.com:{0}\"", false)]
    public async Task AListenerFollowsTheOptions(string options, bool allowed)
    {
        int port;
        using (var free = new TcpListener(IPAddress.Loopback, 0))
        {
            free.Start();
            port = ((IPEndPoint)free.LocalEndpoint).Port;
        }

        await using SshServerListener listener = await ListenWith(string.Format(System.Globalization.CultureInfo.InvariantCulture, options, port));
        SshRig.Ran ran = await _rig.RunAsync(
            listener.LocalEndPoint.Port, ["-o", "ExitOnForwardFailure=yes", "-R", $"{port}:127.0.0.1:9"], "echo in");
        Assert.True((ran.Output == "in\n") == allowed, ran.Output + ran.Log);
    }

    [Theory]
    [InlineData("command=\"printf 'forced:%s' \\\"$SSH_ORIGINAL_COMMAND\\\"\"", "forced:echo asked")]
    [InlineData("restrict,command=\"echo forced\"", "forced\n")]
    [InlineData("environment=\"FOO=from the key\",environment=\"HOME=/nowhere\",command=\"printf '%s|%s' \\\"$FOO\\\" \\\"$HOME\\\"\"", "from the key|")]
    public async Task ACommandAndVariablesComeFromTheKey(string options, string expected)
    {
        await using SshServerListener listener = await ListenWith(options);
        SshRig.Ran ran = await _rig.RunAsync(listener.LocalEndPoint.Port, ["-o", "SetEnv=FOO=from-the-client"], "echo asked");
        Assert.True(ran.Output.StartsWith(expected, StringComparison.Ordinal), ran.Output + ran.Log);
        Assert.DoesNotContain("/nowhere", ran.Output);
    }

    [Theory]
    [InlineData("cert-authority", "alice", true)]
    [InlineData("cert-authority", "bob", false)]
    [InlineData("cert-authority,principals=\"ops\"", "ops", true)]
    [InlineData("cert-authority,principals=\"ops\"", "alice", false)]
    [InlineData("cert-authority,from=\"192.0.2.1\"", "alice", false)]
    [InlineData("", "alice", false)]
    public async Task ACertificateNeedsAnAuthorityLineAndAPrincipalItAccepts(string options, string principal, bool accepted)
    {
        KeyGen("-t", "ed25519", "-N", "", "-f", _rig.PathOf("ca"));
        KeyGen("-s", _rig.PathOf("ca"), "-I", "test", "-n", principal, "-V", "+1h", _rig.PathOf("user.pub"));
        await using SshServerListener listener = await Listen(
            (options.Length == 0 ? "" : options + " ") + File.ReadAllText(_rig.PathOf("ca.pub")));
        Assert.Equal(accepted, await LogsIn(listener.LocalEndPoint.Port));
    }

    private static void KeyGen(params string[] arguments)
    {
        using Process process = Process.Start(new ProcessStartInfo(Path.Combine(Path.GetDirectoryName(SshRig.Ssh)!, "ssh-keygen"), ["-q", .. arguments]))!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }
}
