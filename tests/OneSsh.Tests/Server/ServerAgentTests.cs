using System.Diagnostics;
using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal;

namespace OneSsh.Tests.Server;

/// <summary><c>ssh -A</c> with an agent of the test's own, asked from the session by <c>ssh-add</c>.</summary>
[Collection(nameof(ServerProcessTests))]
public sealed class ServerAgentTests : IDisposable
{
    private readonly SshRig _rig = new();
    private readonly string _agentSocket;
    private readonly Process _agent;

    public ServerAgentTests()
    {
        _agentSocket = _rig.PathOf("a");
        _agent = Process.Start(new ProcessStartInfo(Tool("ssh-agent"), ["-D", "-a", _agentSocket]) { RedirectStandardOutput = true })!;
        Assert.NotNull(_agent.StandardOutput.ReadLine());
        var add = new ProcessStartInfo(Tool("ssh-add"), ["-q", _rig.PathOf("user")]) { RedirectStandardError = true };
        add.Environment["SSH_AUTH_SOCK"] = _agentSocket;
        using Process added = Process.Start(add)!;
        added.WaitForExit();
        Assert.Equal(0, added.ExitCode);
    }

    public void Dispose()
    {
        _agent.Kill();
        _agent.WaitForExit();
        _agent.Dispose();
        _rig.Dispose();
    }

    private static string Tool(string name) => Path.Combine(Path.GetDirectoryName(SshRig.Ssh)!, name);

    private Task<SshServerListener> Listen(bool granted, string options = "")
    {
        string key = File.ReadAllText(_rig.PathOf("user.pub"));
        File.WriteAllText(_rig.PathOf("authorized_keys"), options.Length == 0 ? key : options + " " + key);
        var policy = new SshSessionPolicy { AllowExec = true, AllowAgentForwarding = granted, AcceptEnvironment = ["*"] };
        return SshRig.ListenAsync(_rig.Settings(policy).WithProcesses(new SshProcessBackend(new SshProcessBackendOptions { Shell = "/bin/sh" })));
    }

    private string[] Forward => ["-A", "-o", $"IdentityAgent={_agentSocket}", "-o", "SetEnv=SSH_AUTH_SOCK=/forged"];

    [UnsupportedOSPlatform("windows")]
    private static void OnlyItsUserCanReach(string socket)
    {
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(socket));
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.GetDirectoryName(socket)!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSessionReachesTheClientsAgentUntilItEnds(bool lost)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        await using SshServerListener listener = await Listen(granted: true);
        SshRig.Client client = _rig.Start(
            listener.LocalEndPoint.Port, Forward,
            $"echo \"$SSH_AUTH_SOCK\" > {_rig.PathOf("sock")}; {Tool("ssh-add")} -l; {Tool("ssh-add")} -l; read line");
        await SshRig.Until(() => File.Exists(_rig.PathOf("sock")) && File.ReadAllText(_rig.PathOf("sock")).EndsWith('\n'), "the session");
        string socket = File.ReadAllText(_rig.PathOf("sock")).Trim();
        if (!OperatingSystem.IsWindows())
        {
            OnlyItsUserCanReach(socket);
        }

        if (lost)
        {
            client.Process.Kill();
        }
        else
        {
            await client.Process.StandardInput.WriteLineAsync();
            client.Process.StandardInput.Close();
            SshRig.Ran ran = await client.ExitAsync();
            Assert.True(ran.Output.Split("ED25519").Length == 3, ran.Output + ran.Error + ran.Log);
        }

        await SshRig.Until(() => !Directory.Exists(Path.GetDirectoryName(socket)), "the socket to be removed");
        await SshRig.Until(
            () => _rig.Audit.Events.OfType<SshForwardAudit>().Any(a => a.ChannelType == "auth-agent-req@openssh.com" && a.Closed), "the audit");
    }

    [Theory]
    [InlineData(true, "", true)]
    [InlineData(false, "", false)]
    [InlineData(true, "restrict", false)]
    [InlineData(true, "no-agent-forwarding", false)]
    [InlineData(true, "restrict,agent-forwarding", true)]
    [InlineData(false, "restrict,agent-forwarding", false)]
    public async Task AnAgentNeedsItsGrant(bool granted, string options, bool forwarded)
    {
        await using SshServerListener listener = await Listen(granted, options);
        SshRig.Ran ran = await _rig.RunAsync(listener.LocalEndPoint.Port, Forward, $"echo \"[$SSH_AUTH_SOCK]\"; {Tool("ssh-add")} -l");
        Assert.True(ran.Output.Contains("ED25519", StringComparison.Ordinal) == forwarded, ran.Output + ran.Error + ran.Log + string.Join("\n", _rig.Audit.Events));
        Assert.Equal(!forwarded, ran.Output.StartsWith("[]\n", StringComparison.Ordinal));
    }
}
