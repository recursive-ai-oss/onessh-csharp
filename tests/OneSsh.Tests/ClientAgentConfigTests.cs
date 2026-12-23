using System.Buffers.Binary;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary><c>UpdateHostKeys</c> and <c>ForwardAgent</c> from <c>ssh_config</c>, and agent keys restricted to hosts with
/// <c>ssh-add -h</c>, against <c>sshd</c> and <c>ssh-agent</c>.</summary>
public class ClientAgentConfigTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);
    private static readonly string Bin = Path.Combine(Environment.GetEnvironmentVariable("ONESSH_OPENSSH") ?? string.Empty, "bin");

    [Theory]
    [InlineData("", true, true)]
    [InlineData(" UpdateHostKeys no\n", true, false)]
    [InlineData(" UpdateHostKeys ask\n", true, false)]
    [InlineData(" UpdateHostKeys yes\n", true, true)]
    [InlineData(" UserKnownHostsFile ~/.ssh/known_hosts\n", true, false)]
    [InlineData(" UserKnownHostsFile ~/.ssh/known_hosts\n UpdateHostKeys yes\n", true, true)]
    [InlineData(" StrictHostKeyChecking accept-new\n", true, true)]
    [InlineData(" StrictHostKeyChecking accept-new\n", false, false)]
    public async Task UpdateHostKeysDoesWhatSshDoes(string lines, bool known, bool records)
    {
        string directory = Directory.CreateTempSubdirectory("onessh-rotate-").FullName;
        try
        {
            string second = Path.Combine(directory, "second");
            if (Bin.Length > 3)
            {
                SshdFixture.KeyGen(["-t", "ecdsa", "-N", "", "-C", "second test host key", "-f", second]);
            }

            await using SshdFixture sshd = await SshdFixture.StartAsync($"HostKey {second}");
            Configure(sshd, lines);
            if (!known)
            {
                File.Delete(sshd.KnownHosts);
            }

            Assert.True((await RunAsync(sshd, null, "true")).IsSuccess);
            string added = File.ReadAllText(second + ".pub").Split(' ')[1];
            Assert.Equal(records, File.ReadAllText(sshd.KnownHosts).Contains(added, StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData("", false)]
    [InlineData(" ForwardAgent no\n", false)]
    [InlineData(" ForwardAgent yes\n", true)]
    [InlineData(" ForwardAgent SOCKET\n", true)]
    [InlineData(" ForwardAgent $OTHER\n", true)]
    [InlineData(" ForwardAgent $UNSET\n", false)]
    [InlineData(" ForwardAgent yes\n IdentityAgent none\n", false)]
    public async Task ForwardAgentLendsTheNamedAgent(string lines, bool forwarded)
    {
        string directory = Directory.CreateTempSubdirectory("f-").FullName;
        try
        {
            await using SshdFixture sshd = await SshdFixture.StartAsync($"AgentSocketPath shared:{directory}");
            await using TestAgent own = await TestAgent.StartAsync();
            await using TestAgent other = await TestAgent.StartAsync();
            other.AddNewKey("ed25519");
            TestAgent lent = lines.Contains("yes", StringComparison.Ordinal) ? own : other;
            own.Add(sshd.UserKey);
            Configure(sshd, lines.Replace("SOCKET", other.Socket, StringComparison.Ordinal));
            var variables = new Dictionary<string, string?> { ["OTHER"] = other.Socket };

            string listed = (await RunAsync(sshd, own.Socket, $"{Path.Combine(Bin, "ssh-add")} -l; echo \"socket=$SSH_AUTH_SOCK\"", variables)).StandardOutput;

            Assert.Equal(forwarded, !listed.Contains("socket=\n", StringComparison.Ordinal));
            if (forwarded)
            {
                Assert.Contains(lent == own ? "test user key" : "test agent key", listed);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData(" ForwardX11 yes\n", "")]
    [InlineData(" ForwardAgent yes\n", "")]
    [InlineData(" ForwardAgent yes\n", "AllowAgentForwarding no")]
    public async Task ForwardingThatCannotBeHadDoesNotStopTheCommand(string lines, string server)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync(server);
        Configure(sshd, lines);
        await using TestAgent? agent = server.Length > 0 ? await TestAgent.StartAsync() : null;

        SshResult result = await RunAsync(sshd, agent?.Socket, "echo \"ran:$DISPLAY:$SSH_AUTH_SOCK\"");

        Assert.Equal("ran::\n", result.StandardOutput);
    }

    [Fact]
    public async Task AJumpHostIsNotLentTheAgentAndCopiesAreNot()
    {
        string directory = Directory.CreateTempSubdirectory("f-").FullName;
        try
        {
            await using SshdFixture jump = await SshdFixture.StartAsync($"AgentSocketPath shared:{directory}");
            await using SshdFixture target = await SshdFixture.StartAsync($"AgentSocketPath shared:{directory}");
            await using TestAgent agent = await TestAgent.StartAsync();
            agent.Add(target.UserKey);
            ConfigureJump(target, jump, " ForwardAgent yes\n", string.Empty);

            await using SshConnection connection = await Ssh.ConnectAsync("box", EnvironmentFor(target, agent.Socket), null, default).WaitAsync(Patience);
            Assert.Contains("test user key", (await connection.RunAsync($"{Path.Combine(Bin, "ssh-add")} -l").WaitAsync(Patience)).StandardOutput);
            string local = Path.Combine(directory, "file"), copy = Path.Combine(directory, "copy");
            File.WriteAllText(local, "x");
            int before = Count(target.Log, "agent");
            await connection.UploadAsync(local, copy).WaitAsync(Patience);
            Assert.Equal(before, Count(target.Log, "agent"));
            Assert.DoesNotContain("agent", jump.Log.Replace("AgentSocketPath", string.Empty, StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

        static int Count(string log, string word) => log.Split(word).Length - 1;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AKeyLimitedToAHostLogsInThereOnly(bool allowed)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshdFixture other = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        AddLimited(agent, sshd.UserKey, allowed ? sshd : other);
        File.Delete(sshd.UserKey);
        Configure(sshd, string.Empty);

        if (allowed)
        {
            Assert.True((await RunAsync(sshd, agent.Socket, "true")).IsSuccess);
        }
        else
        {
            await Assert.ThrowsAsync<SshAuthenticationException>(() => RunAsync(sshd, agent.Socket, "true"));
            Assert.DoesNotContain("Accepted publickey", sshd.Log, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ThroughAJumpHostEachLoginIsBoundToItsOwnHost(bool targetAllowed)
    {
        await using SshdFixture jump = await SshdFixture.StartAsync();
        await using SshdFixture target = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        AddLimited(agent, jump.UserKey, jump);
        AddLimited(agent, target.UserKey, targetAllowed ? target : jump);
        File.Delete(jump.UserKey);
        File.Delete(target.UserKey);
        ConfigureJump(target, jump, string.Empty, string.Empty);

        if (targetAllowed)
        {
            Assert.True((await RunAsync(target, agent.Socket, "true")).IsSuccess);
        }
        else
        {
            await Assert.ThrowsAsync<SshAuthenticationException>(() => RunAsync(target, agent.Socket, "true"));
            Assert.DoesNotContain("Accepted publickey", target.Log, StringComparison.Ordinal);
        }

        Assert.Contains("Accepted publickey", jump.Log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnAgentThatDoesNotKnowTheBindingStillSigns()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        agent.Add(sshd.UserKey);
        File.Delete(sshd.UserKey);
        Configure(sshd, string.Empty);
        string directory = Directory.CreateTempSubdirectory("o-").FullName;
        using var stop = new CancellationTokenSource();
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "a")));
        listener.Listen();
        int refused = 0;

        // Passes everything on except extensions, which it answers with a failure.
        Task old = Task.Run(async () =>
        {
            while (true)
            {
                using Socket client = await listener.AcceptAsync(stop.Token);
                using var upstream = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await upstream.ConnectAsync(new UnixDomainSocketEndPoint(agent.Socket), stop.Token);
                await using var local = new NetworkStream(client);
                await using var real = new NetworkStream(upstream);
                byte[] header = new byte[4];
                while (await local.ReadAtLeastAsync(header, 4, throwOnEndOfStream: false, stop.Token) == 4)
                {
                    byte[] body = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
                    await local.ReadExactlyAsync(body, stop.Token);
                    if (body[0] == 27)
                    {
                        refused++;
                        await local.WriteAsync(new byte[] { 0, 0, 0, 1, 5 }, stop.Token);
                        continue;
                    }

                    await real.WriteAsync(header, stop.Token);
                    await real.WriteAsync(body, stop.Token);
                    await real.ReadExactlyAsync(header, stop.Token);
                    byte[] reply = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
                    await real.ReadExactlyAsync(reply, stop.Token);
                    await local.WriteAsync(header, stop.Token);
                    await local.WriteAsync(reply, stop.Token);
                }
            }
        });

        try
        {
            Assert.True((await RunAsync(sshd, Path.Combine(directory, "a"), "true")).IsSuccess);
            Assert.True(refused > 0);
        }
        finally
        {
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => old);
            Directory.Delete(directory, recursive: true);
        }
    }

    // Allows the key for the server's host key only. The destination is named by the address known_hosts has for it.
    private static void AddLimited(TestAgent agent, string keyFile, SshdFixture destination)
    {
        string name = $"[127.0.0.1]:{destination.Port}";
        agent.Add(keyFile, "-H", destination.KnownHosts, "-h", name);
    }

    private static SshEnvironment EnvironmentFor(SshdFixture sshd, string? socket, Dictionary<string, string?>? more = null)
    {
        var variables = new Dictionary<string, string?>(more ?? [])
        {
            ["HOME"] = sshd.Home,
            ["USER"] = Environment.UserName,
            ["SSH_AUTH_SOCK"] = socket,
        };
        return new SshEnvironment(name => variables.GetValueOrDefault(name), () => [], Path.Combine(sshd.Home, "etc"));
    }

    private static async Task<SshResult> RunAsync(SshdFixture sshd, string? socket, string command, Dictionary<string, string?>? more = null)
    {
        await using SshConnection connection = await Ssh.ConnectAsync("box", EnvironmentFor(sshd, socket, more), null, default).WaitAsync(Patience);
        return await connection.RunAsync(command).WaitAsync(Patience);
    }

    private static void Configure(SshdFixture sshd, string lines) =>
        Write(sshd, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n{lines}");

    // Both hosts' keys go in the target's home, which is the one read.
    private static void ConfigureJump(SshdFixture target, SshdFixture jump, string targetLines, string jumpLines)
    {
        File.AppendAllText(target.KnownHosts, File.ReadAllText(jump.KnownHosts));
        string identities = File.Exists(jump.UserKey) ? $" IdentityFile {jump.UserKey}\n" : string.Empty;
        Write(target, $"Host box\n HostName 127.0.0.1\n Port {target.Port}\n ProxyJump hop\n{targetLines}"
            + $"Host hop\n HostName 127.0.0.1\n Port {jump.Port}\n{identities}{jumpLines}");
    }

    private static void Write(SshdFixture sshd, string text)
    {
        string path = Path.Combine(sshd.Home, ".ssh", "config");
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }
}
