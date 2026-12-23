using System.Collections.Immutable;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal;

namespace OneSsh.Tests.Server;

/// <summary>A forced command replaces what was asked for and grants nothing by itself: a principal granted only one subsystem, or
/// only scp, who can write their own <c>authorized_keys</c> must not get a command run by adding <c>command=</c>.</summary>
[Collection(nameof(ServerProcessTests))]
public sealed class ServerForcedCommandTests : IDisposable
{
    private readonly SshRig _rig = new();

    public void Dispose() => _rig.Dispose();

    [Theory]
    // What is granted, what is asked, whether the key forces a command, what then runs.
    [InlineData("shell", "shell", false, "shell")]
    [InlineData("shell", "shell", true, "forced")]
    [InlineData("exec", "exec", false, "exec")]
    [InlineData("exec", "exec", true, "forced")]
    [InlineData("exec", "shell", true, "")]
    [InlineData("subsystem", "subsystem", false, "subsystem")]
    [InlineData("subsystem", "subsystem", true, "")]
    [InlineData("subsystem shell", "subsystem", true, "forced")]
    [InlineData("subsystem exec", "subsystem", true, "forced")]
    [InlineData("subsystem", "exec", true, "")]
    [InlineData("scp", "scp", false, "scp")]
    [InlineData("scp", "scp", true, "")]
    [InlineData("scp", "exec", true, "")]
    [InlineData("scp exec", "scp", true, "forced")]
    public async Task OnlyAGrantToRunCommandsLetsAForcedCommandRun(string grants, string asked, bool forced, string expected)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The forced commands are Unix shell commands.");

        string marker = _rig.PathOf("ran");
        string root = Directory.CreateDirectory(_rig.PathOf("root")).FullName;
        File.WriteAllText(Path.Combine(root, "f"), "content");
        string key = File.ReadAllText(_rig.PathOf("user.pub"));
        File.WriteAllText(_rig.PathOf("authorized_keys"), forced ? $"command=\"echo forced > {marker}\" {key}" : key);
        var policy = new SshSessionPolicy
        {
            AllowShell = grants.Contains("shell", StringComparison.Ordinal),
            AllowExec = grants.Contains("exec", StringComparison.Ordinal),
            Subsystems = grants.Contains("subsystem", StringComparison.Ordinal) ? ["sftp"] : [],
            Scp = grants.Contains("scp", StringComparison.Ordinal) ? new SshScpGrant(root) { Read = true } : null,
        };
        SshSessionHandler Marks(string what) => (_, _) =>
        {
            File.WriteAllText(marker, what + "\n");
            return Task.FromResult(0);
        };
        SshSessionHandler processes = SshSessionHandlers.Process(new SshProcessBackend(new SshProcessBackendOptions { Shell = "/bin/sh" }));
        SshServerSettings settings = _rig.Settings(policy) with
        {
            Shell = Marks("shell"),
            Exec = forced ? processes : Marks("exec"),
            Subsystems = ImmutableDictionary<string, SshSessionHandler>.Empty.Add("sftp", Marks("subsystem")),
        };
        await using SshServerListener listener = await SshRig.ListenAsync(settings);
        int port = listener.LocalEndPoint.Port;

        SshRig.Ran ran = asked switch
        {
            "shell" => await _rig.RunAsync(port, []),
            "exec" => await _rig.RunAsync(port, [], "anything"),
            "subsystem" => await _rig.RunAsync(port, ["-s"], "sftp"),
            _ => await _rig.RunAsync(port, [], "scp -f f"),
        };

        // The built-in scp server answers the closed input with its own failure; what it wrote says that it ran.
        string got = File.Exists(marker) ? File.ReadAllText(marker).Trim() : ran.Log.Contains("Exit status 1", StringComparison.Ordinal) ? "scp" : "";
        Assert.True(got == expected, $"ran '{got}'\n{ran.Log}");
    }
}
