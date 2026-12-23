using System.Diagnostics;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>An OpenSSH <c>ssh-agent</c> of the test's own, on a socket in a scratch directory.</summary>
internal sealed class TestAgent : IAsyncDisposable
{
    private readonly Process _agent;
    private readonly string _directory;
    private int _keys;
    private bool _disposed;

    private TestAgent(Process agent, string directory)
    {
        _agent = agent;
        _directory = directory;
    }

    public string Socket => Path.Combine(_directory, "a");

    public static async Task<TestAgent> StartAsync()
    {
        string directory = Directory.CreateTempSubdirectory("a-").FullName;
        var agent = new TestAgent(Process.Start(Tool("ssh-agent", "-D", "-a", Path.Combine(directory, "a")))!, directory);
        // The socket's file is there a moment before the agent listens on it.
        for (int wait = 0; ; wait++)
        {
            using var probe = new System.Net.Sockets.Socket(
                System.Net.Sockets.AddressFamily.Unix, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Unspecified);
            try
            {
                await probe.ConnectAsync(new System.Net.Sockets.UnixDomainSocketEndPoint(agent.Socket));
                break;
            }
            catch (System.Net.Sockets.SocketException) when (wait < 1500)
            {
                await Task.Delay(20);
            }
        }

        return agent;
    }

    /// <summary>Makes a key beside the socket, adds it, and returns the private key's path.</summary>
    public string AddNewKey(string type, string? bits = null)
    {
        string path = Path.Combine(_directory, $"key{_keys++}");
        SshdFixture.KeyGen(["-t", type, .. bits is null ? Array.Empty<string>() : ["-b", bits], "-N", "", "-C", "test agent key", "-f", path]);
        Add(path);
        return path;
    }

    public void Add(string keyFile, params string[] options)
    {
        ProcessStartInfo start = Tool("ssh-add", ["-q", .. options, keyFile]);
        start.Environment["SSH_AUTH_SOCK"] = Socket;
        using Process add = Process.Start(start)!;
        add.WaitForExit();
        Assert.Equal(0, add.ExitCode);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _agent.Kill();
        await _agent.WaitForExitAsync();
        _agent.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private static ProcessStartInfo Tool(string name, params string[] arguments) =>
        new(Path.Combine(Environment.GetEnvironmentVariable("ONESSH_OPENSSH")!, "bin", name), arguments)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
        };
}
