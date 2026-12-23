using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Keys held by OpenSSH's <c>ssh-agent</c>, against its <c>sshd</c>.</summary>
public class ClientAgentTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private static SshEnvironment Environment(SshdFixture sshd, string? socket, TimeSpan? list = null, TimeSpan? sign = null)
    {
        var variables = new Dictionary<string, string?> { ["HOME"] = sshd.Home, ["USER"] = System.Environment.UserName, ["SSH_AUTH_SOCK"] = socket };
        return new SshEnvironment(
            name => variables.GetValueOrDefault(name), () => [], Path.Combine(sshd.Home, "etc"), list, sign);
    }

    private static void Configure(SshdFixture sshd, string lines)
    {
        string path = Path.Combine(sshd.Home, ".ssh", "config");
        File.WriteAllText(path, $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n{lines}");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static async Task<string> EchoAsync(SshEnvironment environment)
    {
        await using SshConnection connection = await Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience);
        return (await connection.RunAsync("printf ok").WaitAsync(Patience)).StandardOutput;
    }

    // The fingerprints sshd saw offered and accepted, in order.
    private static List<string> Accepted(SshdFixture sshd) =>
        [.. sshd.Log.Split('\n').Where(l => l.Contains("Accepted publickey", StringComparison.Ordinal) || l.Contains("Partial publickey", StringComparison.Ordinal)).Select(l => l.Trim().Split(' ')[^1])];

    [Theory]
    [InlineData("ed25519", null)]
    [InlineData("ecdsa", "256")]
    [InlineData("ecdsa", "384")]
    [InlineData("ecdsa", "521")]
    [InlineData("rsa", "2048")]
    [InlineData("rsa", "3072")]
    public async Task AKeyOnlyTheAgentHasLogsIn(string type, string? bits)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        string key = agent.AddNewKey(type, bits);
        sshd.Authorize(key + ".pub");
        File.Delete(key);
        File.Delete(sshd.UserKey);
        Configure(sshd, string.Empty);

        Assert.Equal("ok", await EchoAsync(Environment(sshd, agent.Socket)));
        Assert.Contains("Accepted publickey", sshd.Log, StringComparison.Ordinal);

        // The low level: every key of the agent, and one by its public key, with no environment read.
        var client = new SshAgentClient(new SshAgentOptions { SocketPath = agent.Socket });
        ImmutableArray<SshPublicKeyCredential> all = await SshCredential.AgentKeysAsync(client);
        SshPublicKeyCredential one = SshCredential.AgentKey(client, Assert.Single(all).PublicKey);
        foreach (SshPublicKeyCredential credential in new[] { all[0], one })
        {
            var settings = new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = sshd.Port,
                UserName = System.Environment.UserName,
                Credentials = [credential],
                HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(sshd.KnownHosts),
            };
            await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
        }
    }

    [Fact]
    public async Task AgentKeysThatFilesNameComeFirstThenTheOthersThenFiles()
    {
        // Every key is authorized and two are required, so the order shows in the log.
        await using SshdFixture sshd = await SshdFixture.StartAsync("AuthenticationMethods publickey,publickey");
        await using TestAgent agent = await TestAgent.StartAsync();
        string other = agent.AddNewKey("ed25519");
        string named = agent.AddNewKey("ed25519");
        sshd.Authorize(other + ".pub");
        sshd.Authorize(named + ".pub");
        SshEnvironment environment = Environment(sshd, agent.Socket);

        // The private key is not there: the public one names the agent's key.
        File.Delete(named);
        File.Delete(other);
        Configure(sshd, $" IdentityFile {sshd.UserKey}\n IdentityFile {named}\n");
        Assert.Equal("ok", await EchoAsync(environment));
        Assert.Equal([Fingerprint(named + ".pub"), Fingerprint(other + ".pub")], Accepted(sshd));

        // IdentitiesOnly leaves the other agent key out: the named one, then the file.
        Configure(sshd, $" IdentityFile {sshd.UserKey}\n IdentityFile {named}.pub\n IdentitiesOnly yes\n");
        Assert.Equal("ok", await EchoAsync(environment));
        Assert.Equal([Fingerprint(named + ".pub"), Fingerprint(sshd.UserKey + ".pub")], Accepted(sshd).Skip(2));
    }

    [Fact]
    public async Task AnEncryptedIdentityFileWorksThroughTheAgent()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        agent.Add(sshd.UserKey);
        SshdFixture.KeyGen("-p", "-P", "", "-N", "a passphrase", "-f", sshd.UserKey);
        sshd.Authorize(sshd.UserKey + ".pub");
        File.Delete(sshd.UserKey + ".pub");
        Configure(sshd, " IdentitiesOnly yes\n");

        Assert.Equal("ok", await EchoAsync(Environment(sshd, agent.Socket)));

        // Without the agent the error says what is missing.
        SshAuthenticationException failure = await Assert.ThrowsAsync<SshAuthenticationException>(() => EchoAsync(Environment(sshd, null)));
        Assert.Contains("passphrase", failure.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("$OTHER_AGENT")]
    [InlineData("/nowhere/agent.sock")]
    public async Task IdentityAgentChoosesTheAgentAndAnAbsentOneDoesNotStopTheLogin(string value)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        Configure(sshd, $" IdentityAgent {value}\n");

        Assert.Equal("ok", await EchoAsync(Environment(sshd, agent.Socket)));
    }

    [Fact]
    public async Task ADeadARefusingAndAHungAgentLeaveTheNextKey()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using TestAgent agent = await TestAgent.StartAsync();
        string first = agent.AddNewKey("ed25519");
        string second = agent.AddNewKey("ed25519");
        sshd.Authorize(first + ".pub");
        sshd.Authorize(second + ".pub");
        File.Delete(first);
        File.Delete(second);
        Configure(sshd, string.Empty);

        // Lists the keys and will not sign; lists them and never answers a signature; never answers at all.
        foreach (Fault fault in new[] { Fault.RefuseSigning, Fault.HangSigning, Fault.HangListing })
        {
            await using var proxy = new FaultyAgent(agent.Socket, Path.Combine(sshd.Directory, $"{fault}.sock"), fault);
            var clock = Stopwatch.StartNew();

            Assert.Equal("ok", await EchoAsync(Environment(sshd, proxy.Socket, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2))));

            // One wait at most, however many keys the agent holds.
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(30), fault.ToString());
            Assert.Equal(fault == Fault.HangSigning ? 1 : fault == Fault.RefuseSigning ? 2 : 0, proxy.Signatures);
        }

        // A socket whose agent is gone.
        string socket = agent.Socket;
        await agent.DisposeAsync();
        Assert.Equal("ok", await EchoAsync(Environment(sshd, socket)));
    }

    private static string Fingerprint(string publicKeyFile) =>
        RecursiveAI.OneCrypto.Wire.Ssh.SshPublicKey.ParseAuthorizedKey(File.ReadAllText(publicKeyFile).Trim()).Fingerprint;

    private enum Fault
    {
        RefuseSigning,
        HangSigning,
        HangListing,
    }

    // Stands between the client and the agent, and fails as asked.
    private sealed class FaultyAgent : IAsyncDisposable
    {
        private const byte SignRequest = 13;

        private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _serving;
        private int _signatures;

        public FaultyAgent(string agent, string socket, Fault fault)
        {
            Socket = socket;
            _listener.Bind(new UnixDomainSocketEndPoint(socket));
            _listener.Listen();
            _serving = Task.Run(async () =>
            {
                var held = new List<Socket>();
                try
                {
                    while (true)
                    {
                        Socket client = await _listener.AcceptAsync(_stop.Token);
                        held.Add(client);
                        var stream = new NetworkStream(client);
                        using var upstream = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                        await upstream.ConnectAsync(new UnixDomainSocketEndPoint(agent), _stop.Token);
                        using var real = new NetworkStream(upstream);
                        while (true)
                        {
                            byte[] request;
                            try
                            {
                                request = await ReadAsync(stream, _stop.Token);
                            }
                            catch (Exception ex) when (ex is IOException)
                            {
                                break;
                            }

                            bool sign = request[4] == SignRequest;
                            _signatures += sign ? 1 : 0;
                            if (fault == Fault.HangListing || (sign && fault == Fault.HangSigning))
                            {
                                break;
                            }

                            if (sign && fault == Fault.RefuseSigning)
                            {
                                await stream.WriteAsync(new byte[] { 0, 0, 0, 1, 5 }, _stop.Token);
                            }
                            else
                            {
                                await real.WriteAsync(request, _stop.Token);
                                await stream.WriteAsync(await ReadAsync(real, _stop.Token), _stop.Token);
                            }
                        }

                        if (fault != Fault.HangListing && fault != Fault.HangSigning)
                        {
                            client.Shutdown(SocketShutdown.Send);
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
                finally
                {
                    held.ForEach(s => s.Dispose());
                }
            });
        }

        public string Socket { get; }

        public int Signatures => _signatures;

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _serving;
            _listener.Dispose();
            _stop.Dispose();
        }

        // One length-prefixed message, prefix included.
        private static async Task<byte[]> ReadAsync(Stream stream, CancellationToken cancellationToken)
        {
            var header = new byte[4];
            await stream.ReadExactlyAsync(header, cancellationToken);
            var message = new byte[4 + BinaryPrimitives.ReadUInt32BigEndian(header)];
            header.CopyTo(message, 0);
            await stream.ReadExactlyAsync(message.AsMemory(4), cancellationToken);
            return message;
        }
    }
}
