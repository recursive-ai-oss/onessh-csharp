using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

/// <summary>Keys and files in a scratch directory for a OneSsh server on loopback, and a real <c>ssh</c> to use against it. Skipped
/// unless ONESSH_OPENSSH names an OpenSSH installation.</summary>
internal sealed class SshRig : IDisposable
{
    private static readonly string? OpenSsh = Environment.GetEnvironmentVariable("ONESSH_OPENSSH");

    private readonly List<Process> _processes = [];
    private int _logs;

    public SshRig()
    {
        if (OpenSsh is null || OperatingSystem.IsWindows())
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        // Short, since a Unix socket path must fit in about a hundred bytes.
        Directory = System.IO.Directory.CreateTempSubdirectory("osr-").FullName;
        KeyGen("-t", "ed25519", "-N", "", "-f", PathOf("user"));
        KeyGen("-t", "ed25519", "-N", "", "-f", PathOf("host"));
        File.Copy(PathOf("user.pub"), PathOf("authorized_keys"));
    }

    public string Directory { get; }

    public static string Ssh => Path.Combine(OpenSsh!, "bin/ssh");

    public Recorder Audit { get; } = new();

    /// <summary>Variables given to the <c>ssh</c> processes started here.</summary>
    public Dictionary<string, string> Variables { get; } = [];

    public string PathOf(string name) => Path.Combine(Directory, name);

    public SshServerSettings Settings(SshSessionPolicy policy) => new()
    {
        HostKeys = [new SshHostKey(ReadKey("host"))],
        Authenticator = SshAuthenticators.AuthorizedKeys(PathOf("authorized_keys")),
        Policy = policy,
        Audit = Audit,
    };

    public static Task<SshServerListener> ListenAsync(SshServerSettings settings) =>
        SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);

    public Task<SshConnection> ConnectAsync(int port) => SshConnection.ConnectAsync(new SshClientSettings
    {
        Host = "127.0.0.1",
        Port = port,
        UserName = "alice",
        Credentials = [SshCredential.Key(ReadKey("user"))],
        HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(Trust(port)),
    }).WaitAsync(Servers.Patience);

    public ISigningKey ReadKey(string name) => SshKeyFile.Read(File.ReadAllBytes(PathOf(name)));

    private string Trust(int port)
    {
        string path = PathOf($"known_hosts-{port}");
        File.WriteAllText(path, $"[127.0.0.1]:{port} {File.ReadAllText(PathOf("host.pub"))}");
        return path;
    }

    /// <summary>The arguments of an <c>ssh</c> that uses nothing of the user's.</summary>
    public string[] Arguments(int port, string log, string[] options, params string[] command) => Arguments(port, log, Trust(port), options, command);

    private string[] Arguments(int port, string log, string knownHosts, string[] options, string[] command) =>
    [
        "-F", "none", "-v", "-E", log, "-p", port.ToString(CultureInfo.InvariantCulture), .. options,
        "-o", $"UserKnownHostsFile={knownHosts}", "-o", "GlobalKnownHostsFile=none", "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-i", PathOf("user"),
        "alice@127.0.0.1", .. command,
    ];

    public Client Start(int port, string[] options, params string[] command) => Start(port, Trust(port), options, command);

    /// <summary>With a known hosts file of the test's own.</summary>
    public Client Start(int port, string knownHosts, string[] options, string[] command)
    {
        string log = PathOf($"ssh-{Interlocked.Increment(ref _logs)}.log");
        var start = new ProcessStartInfo(Ssh, Arguments(port, log, knownHosts, options, command))
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("DISPLAY");
        start.Environment["HOME"] = Directory;
        start.Environment.Remove("XAUTHORITY");
        foreach ((string name, string value) in Variables)
        {
            start.Environment[name] = value;
        }

        Process process = Process.Start(start)!;
        _processes.Add(process);
        return new Client(process, log);
    }

    /// <summary>A real <c>scp -O</c> using nothing of the user's. Remote operands start with <c>alice@127.0.0.1:</c>.</summary>
    public async Task<Ran> ScpAsync(int port, params string[] operands)
    {
        string log = PathOf($"scp-{Interlocked.Increment(ref _logs)}.log");
        var start = new ProcessStartInfo(Path.Combine(OpenSsh!, "bin/scp"),
        [
            "-O", "-S", Ssh, "-F", "none", "-P", port.ToString(CultureInfo.InvariantCulture),
            "-o", $"UserKnownHostsFile={Trust(port)}", "-o", "GlobalKnownHostsFile=none", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-i", PathOf("user"), .. operands,
        ])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Directory,
        };
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("DISPLAY");
        start.Environment["HOME"] = Directory;
        Process process = Process.Start(start)!;
        _processes.Add(process);
        process.StandardInput.Close();
        return await new Client(process, log).ExitAsync();
    }

    public async Task<Ran> RunAsync(int port, string[] options, params string[] command)
    {
        Client client = Start(port, options, command);
        client.Process.StandardInput.Close();
        return await client.ExitAsync();
    }

    public static async Task Until(Func<bool> condition, string what = "the condition")
    {
        var clock = Stopwatch.StartNew();
        while (!condition())
        {
            Assert.True(clock.Elapsed < Servers.Patience, "timed out waiting for " + what);
            await Task.Delay(20);
        }
    }

    private static void KeyGen(params string[] arguments)
    {
        using Process process = Process.Start(new ProcessStartInfo(Path.Combine(OpenSsh!, "bin/ssh-keygen"), ["-q", .. arguments]))!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    public void Dispose()
    {
        foreach (Process process in _processes)
        {
            if (!process.HasExited)
            {
                process.Kill();
                process.WaitForExit();
            }

            process.Dispose();
        }

        System.IO.Directory.Delete(Directory, recursive: true);
    }

    internal sealed record Ran(int Code, string Output, string Error, string Log);

    internal sealed class Client
    {
        private readonly string _log;
        private readonly Task<string> _output;
        private readonly Task<string> _error;

        public Client(Process process, string log)
        {
            Process = process;
            _log = log;
            _output = process.StandardOutput.ReadToEndAsync();
            _error = process.StandardError.ReadToEndAsync();
        }

        public Process Process { get; }

        public string Log => File.Exists(_log) ? File.ReadAllText(_log) : "";

        public async Task<Ran> ExitAsync()
        {
            await Process.WaitForExitAsync().WaitAsync(Servers.Patience);
            return new Ran(Process.ExitCode, await _output, await _error, Log);
        }
    }
}
