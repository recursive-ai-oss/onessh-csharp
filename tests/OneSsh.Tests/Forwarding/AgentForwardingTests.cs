using System.Diagnostics;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A scripted server that opens agent channels it was not offered, or too many, and agents that are not there or do not
/// answer.</summary>
public class AgentForwardingHostileTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task UnaskedAndSurplusChannelsAreRefused()
    {
        string path = Path.Combine(Path.GetTempPath(), $"a-{Guid.NewGuid():N}"[..14]);
        using var agent = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        agent.Bind(new UnixDomainSocketEndPoint(path));
        agent.Listen(64);
        (SshConnection connection, FakeEngine engine) = await ConnectAsync();
        await using SshConnection owned = connection;

        Open(engine, 100);
        await UntilAsync(() => engine.Rejected.Count == 1);

        await using SshSession session = await connection.ExecuteAsync(new SshCommand("x") { ForwardAgentSocket = path }).WaitAsync(Patience);
        Assert.True(session.IsAgentForwarded);
        Assert.Contains(engine.Channels.Values.Single().Requests, r => r is AuthAgentRequest);
        await Assert.ThrowsAsync<InvalidOperationException>(() => connection.ExecuteAsync(new SshCommand("x") { ForwardAgentSocket = path + "2" }));

        // The agent never answers: each channel holds a place until it is given up.
        for (uint i = 0; i < 17; i++)
        {
            Open(engine, 101 + i);
        }

        await UntilAsync(() => engine.Rejected.Count >= 2);
        Assert.Contains(117u, engine.Rejected);

        // Given up on, each of the others is refused too, and the connection goes on.
        await UntilAsync(() => engine.Rejected.Count == 18);
        Assert.False(session.WaitForExitAsync().IsCompleted);
        File.Delete(path);
    }

    [Fact]
    public async Task AMissingAgentFailsThatChannelOnly()
    {
        (SshConnection connection, FakeEngine engine) = await ConnectAsync();
        await using SshConnection owned = connection;
        await using SshSession session = await connection.ExecuteAsync(
            new SshCommand("x") { ForwardAgentSocket = Path.Combine(Path.GetTempPath(), "no-agent-here") }).WaitAsync(Patience);
        Open(engine, 100);
        await UntilAsync(() => engine.Rejected.Count == 1);
        Assert.False(session.WaitForExitAsync().IsCompleted);
    }

    private static async Task<(SshConnection, FakeEngine)> ConnectAsync()
    {
        var engine = new FakeEngine();
        var settings = new SshClientSettings { Host = "example.test", UserName = "u", HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(), ConnectTimeout = TimeSpan.FromSeconds(2) };
        SshConnection connection = await SshConnection.ConnectAsync(engine, new LoopbackStream(), settings, default).WaitAsync(Patience);
        engine.Driver = connection.Driver;
        return (connection, engine);
    }

    private static void Open(FakeEngine engine, uint channel) => engine.Post(new ChannelOpenRequested(channel, new AuthAgentOpenData()));

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(Patience);
        while (!condition())
        {
            await Task.Delay(10, deadline.Token);
        }
    }
}

/// <summary>Against <c>sshd</c> and <c>ssh-agent</c>.</summary>
public class RotationAndAgentOpenSshTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);
    private static readonly string Bin = Path.Combine(Environment.GetEnvironmentVariable("ONESSH_OPENSSH") ?? string.Empty, "bin");

    [Fact]
    public async Task ARotatedHostKeyIsRecordedAndARetiredOneRemoved()
    {
        string directory = Directory.CreateTempSubdirectory("onessh-rotate-").FullName;
        try
        {
            string second = Path.Combine(directory, "second");
            await using SshdFixture server = await RotatedAsync(second);
            string before = File.ReadAllText(server.KnownHosts);
            string added = File.ReadAllText(second + ".pub").Split(' ')[1];

            await RunAsync(server, SshHostKeyVerifiers.KnownHosts(server.KnownHosts));
            Assert.Equal(before, File.ReadAllText(server.KnownHosts));

            // A line for a key the server does not have.
            string retired;
            using (var other = OneCrypto.Primitives.Ed25519PrivateKey.Generate())
            {
                using var blob = new OneCrypto.Wire.Ssh.SshWriter();
                blob.WriteString("ssh-ed25519"u8);
                blob.WriteString(other.PublicKey.ToArray());
                retired = before.Split(' ')[0] + " ssh-ed25519 " + Convert.ToBase64String(blob.Written) + "\n";
            }

            File.AppendAllText(server.KnownHosts, retired);
            await RunAsync(server, SshHostKeyVerifiers.KnownHostsUpdating(server.KnownHosts));
            string after = File.ReadAllText(server.KnownHosts);
            Assert.Contains(added, after);
            Assert.StartsWith(before, after);
            Assert.DoesNotContain(retired, after);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task TheForwardedAgentIsListedOnTheServerAndRestrictionsHold()
    {
        string directory = Directory.CreateTempSubdirectory("onessh-agent-").FullName;
        Process? agent = null;
        try
        {
            await using SshdFixture server = await SshdFixture.StartAsync($"AgentSocketPath shared:{directory}");
            string socket = Path.Combine(directory, "a");
            agent = Process.Start(Command("ssh-agent", socket, "-D", "-a", socket))!;
            await UntilAsync(() => File.Exists(socket));
            string elsewhere = Path.Combine(directory, "elsewhere"), restricted = Path.Combine(directory, "restricted");
            await ToolAsync("ssh-keygen", socket, "-q", "-t", "ed25519", "-N", "", "-C", "test elsewhere", "-f", elsewhere);
            await ToolAsync("ssh-keygen", socket, "-q", "-t", "ed25519", "-N", "", "-C", "restricted-key", "-f", restricted);
            File.WriteAllText(elsewhere + ".known", "elsewhere.example " + File.ReadAllText(elsewhere + ".pub"));
            await ToolAsync("ssh-add", socket, "-q", server.UserKey);
            await ToolAsync("ssh-add", socket, "-q", "-H", elsewhere + ".known", "-h", "elsewhere.example", restricted);
            string command = $"{Path.Combine(Bin, "ssh-add")} -l";

            await using SshConnection connection = await server.ConnectAsync();
            Assert.False((await connection.RunAsync(command).WaitAsync(Patience)).IsSuccess);

            for (int i = 0; i < 2; i++)
            {
                await using SshSession session = await connection.ExecuteAsync(new SshCommand(command) { ForwardAgentSocket = socket }).WaitAsync(Patience);
                Assert.True(session.IsAgentForwarded, server.Log);
                using var output = new MemoryStream();
                await session.StandardOutput.CopyToAsync(output).WaitAsync(Patience);
                Assert.Equal(0, (await session.WaitForExitAsync().WaitAsync(Patience)).Status);
                string listed = System.Text.Encoding.UTF8.GetString(output.ToArray());
                Assert.Contains("test user key", listed);
                Assert.DoesNotContain("restricted-key", listed);
            }
        }
        finally
        {
            agent?.Kill();
            agent?.Dispose();
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task AnAgentThatStopsAnsweringLosesItsChannelOnly()
    {
        string directory = Directory.CreateTempSubdirectory("onessh-hung-").FullName;
        try
        {
            await using SshdFixture server = await SshdFixture.StartAsync($"AgentSocketPath shared:{directory}");
            string path = Path.Combine(directory, "a");
            using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(path));
            listener.Listen();

            // Answers the binding with success and then nothing.
            Task agent = Task.Run(async () =>
            {
                using Socket peer = await listener.AcceptAsync();
                byte[] buffer = new byte[4096];
                await peer.ReceiveAsync(buffer);
                await peer.SendAsync(new byte[] { 0, 0, 0, 1, 6 });
                while (await peer.ReceiveAsync(buffer) > 0)
                {
                }
            });
            await using SshConnection connection = await server.ConnectAsync(
                change: s => s with { Limits = s.Limits with { AuthenticationTimeout = TimeSpan.FromSeconds(3) }, ForwardAgentSocket = path });
            SshResult result = await connection.RunAsync($"{Path.Combine(Bin, "ssh-add")} -l").WaitAsync(Patience);
            Assert.False(result.IsSuccess);
            await agent.WaitAsync(Patience);
            Assert.True((await connection.RunAsync("true").WaitAsync(Patience)).IsSuccess);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task AnAuthenticationTimeoutLongerThanATimerTakesStillLendsTheAgent()
    {
        string directory = Directory.CreateTempSubdirectory("onessh-long-").FullName;
        try
        {
            await using SshdFixture server = await SshdFixture.StartAsync($"AgentSocketPath shared:{directory}");
            string path = Path.Combine(directory, "a");
            using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(path));
            listener.Listen();

            // Answers the binding with success and the request with an empty list of keys.
            Task agent = Task.Run(async () =>
            {
                using Socket peer = await listener.AcceptAsync();
                byte[] buffer = new byte[4096];
                await peer.ReceiveAsync(buffer);
                await peer.SendAsync(new byte[] { 0, 0, 0, 1, 6 });
                await peer.ReceiveAsync(buffer);
                await peer.SendAsync(new byte[] { 0, 0, 0, 5, 12, 0, 0, 0, 0 });
                while (await peer.ReceiveAsync(buffer) > 0)
                {
                }
            });
            await using SshConnection connection = await server.ConnectAsync(
                change: s => s with { Limits = s.Limits with { AuthenticationTimeout = TimeSpan.MaxValue }, ForwardAgentSocket = path });
            SshResult result = await connection.RunAsync($"{Path.Combine(Bin, "ssh-add")} -l").WaitAsync(Patience);
            Assert.Contains("no identities", result.StandardOutput, StringComparison.Ordinal);
            await agent.WaitAsync(Patience);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task<SshdFixture> RotatedAsync(string hostKey)
    {
        if (Environment.GetEnvironmentVariable("ONESSH_OPENSSH") is null)
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        await ToolAsync("ssh-keygen", null, "-q", "-t", "ecdsa", "-N", "", "-C", "second test host key", "-f", hostKey);
        return await SshdFixture.StartAsync($"HostKey {hostKey}");
    }

    private static async Task RunAsync(SshdFixture server, ISshHostKeyVerifier verifier)
    {
        await using SshConnection connection = await server.ConnectAsync(change: s => s with { HostKeyVerifier = verifier });
        Assert.True((await connection.RunAsync("true").WaitAsync(Patience)).IsSuccess);
    }

    private static ProcessStartInfo Command(string tool, string? agent, params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Bin, tool), arguments) { UseShellExecute = false, RedirectStandardError = true };
        start.Environment.Remove("DISPLAY");
        start.Environment["SSH_AUTH_SOCK"] = agent ?? string.Empty;
        return start;
    }

    private static async Task ToolAsync(string tool, string? agent, params string[] arguments)
    {
        using Process process = Process.Start(Command(tool, agent, arguments))!;
        string errors = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(Patience);
        Assert.True(process.ExitCode == 0, errors);
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(Patience);
        while (!condition())
        {
            await Task.Delay(10, deadline.Token);
        }
    }
}
