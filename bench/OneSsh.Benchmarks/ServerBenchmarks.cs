using System.Net;
using BenchmarkDotNet.Attributes;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Benchmarks;

/// <summary>Information only, there being no managed server to compare with: <c>ssh</c> against our server and against
/// <c>sshd</c>, doing the same thing. Our server answers from memory; sshd starts a shell.</summary>
public class ServerBenchmarks
{
    private const string OneSshServer = "OneSsh server";
    private const string Sshd = "sshd";
    private const int Size = 32 * 1024 * 1024;
    private readonly byte[] _block = new byte[32 * 1024];
    private SshServerListener? _listener;
    private int _port;

    public static IEnumerable<string> Ciphers => new[] { Cases.Gcm, "chacha20-poly1305@openssh.com", "aes128-ctr" }
        .Select(cipher => $"{Cases.Curve}|{Cases.Ed25519}|{cipher}|hmac-sha2-256-etm@openssh.com");

    [ParamsSource(nameof(Ciphers))]
    public string Case { get; set; } = "";

    [Params(OneSshServer, Sshd)]
    public string Library { get; set; } = "";

    [GlobalSetup]
    public async Task Setup()
    {
        _port = TestServer.Port;
        if (Library != OneSshServer)
        {
            return;
        }

        var hostKey = SshKeyFile.Read(await File.ReadAllBytesAsync(TestServer.HostKeyFile(Cases.Ed25519)));
        byte[] block = _block;
        _listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = SshAuthenticators.AuthorizedKeys(TestServer.UserKey + ".pub"),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = async (session, cancellationToken) =>
            {
                if (session.Command == "download")
                {
                    for (int left = Size; left > 0; left -= block.Length)
                    {
                        await session.StandardOutput.WriteAsync(block, cancellationToken);
                    }
                }
                else if (session.Command == "upload")
                {
                    await session.StandardInput.CopyToAsync(Stream.Null, cancellationToken);
                }

                return 0;
            },
        });
        _port = _listener.LocalEndPoint.Port;
    }

    [GlobalCleanup]
    public async Task Cleanup()
    {
        if (_listener is not null)
        {
            await _listener.DisposeAsync();
        }
    }

    [Benchmark]
    public Task Connect() => RunAsync("true", 0);

    [Benchmark]
    public Task Download() => RunAsync(Library == Sshd ? $"head -c {Size} /dev/zero" : "download", 0);

    [Benchmark]
    public Task Upload() => RunAsync(Library == Sshd ? "cat > /dev/null" : "upload", Size);

    private Task RunAsync(string command, int input) =>
        Cases.RunOpenSshAsync(Cases.OpenSshArguments(Suite.Parse(Case), _port, command), _block, input);
}
