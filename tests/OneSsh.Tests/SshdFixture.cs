using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>An unprivileged OpenSSH <c>sshd</c> on a loopback port with keys and files of its own in a scratch directory, and a
/// client home beside it. Tests using it are skipped unless <c>ONESSH_OPENSSH</c> names an installation (with bin/ and
/// sbin/).</summary>
internal sealed class SshdFixture : IAsyncDisposable
{
    internal static readonly string? OpenSsh = Environment.GetEnvironmentVariable("ONESSH_OPENSSH");

    private readonly StringBuilder _log = new();
    private readonly Process _sshd;
    private readonly List<Process> _inetd = [];

    private SshdFixture(string directory, int port, Process sshd)
    {
        Directory = directory;
        Port = port;
        _sshd = sshd;
    }

    public string Directory { get; }

    public int Port { get; }

    /// <summary>A home whose <c>.ssh</c> holds the user key as <c>id_ed25519</c> and a <c>known_hosts</c> with the host key.</summary>
    public string Home => Path.Combine(Directory, "home");

    public string UserKey => Path.Combine(Home, ".ssh", "id_ed25519");

    public string KnownHosts => Path.Combine(Home, ".ssh", "known_hosts");

    public string ConfigurationFile => Path.Combine(Directory, "sshd_config");

    /// <summary>The command line of a server for one connection on standard input and output.</summary>
    public string InetdCommand => $"{Path.Combine(OpenSsh!, "sbin", "sshd")} -i -f {ConfigurationFile} -E {Path.Combine(Directory, "inetd-proxy.log")}";

    /// <summary>What the listening server and the ones run over pipes have logged.</summary>
    public string Log
    {
        get
        {
            var log = new StringBuilder();
            lock (_log)
            {
                log.Append(_log);
            }

            foreach (string file in System.IO.Directory.GetFiles(Directory, "inetd-*.log"))
            {
                log.Append(File.ReadAllText(file));
            }

            return log.ToString();
        }
    }

    /// <summary>Settings that log in as the invoking user with the fixture's key under strict host key checking.</summary>
    public SshClientSettings Settings(ISigningKey key) => new()
    {
        Host = "127.0.0.1",
        Port = Port,
        UserName = Environment.UserName,
        Credentials = [SshCredential.Key(key)],
        HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(KnownHosts),
    };

    /// <summary>Lets the key in a public key file log in too.</summary>
    public void Authorize(string publicKeyFile) => File.AppendAllText(UserKey + ".authorized", File.ReadAllText(publicKeyFile));

    public async Task<ISigningKey> ReadUserKeyAsync() => SshKeyFile.Read(await File.ReadAllBytesAsync(UserKey));

    /// <summary>Connects over TCP, or over the pipes of an <c>sshd -i</c> with no socket anywhere.</summary>
    public async Task<SshConnection> ConnectAsync(bool overPipes = false, Func<SshClientSettings, SshClientSettings>? change = null)
    {
        using ISigningKey key = await ReadUserKeyAsync();
        SshClientSettings settings = Settings(key);
        settings = change?.Invoke(settings) ?? settings;
        Task<SshConnection> connecting = overPipes
            ? SshConnection.ConnectAsync(StartOverPipes(), settings)
            : SshConnection.ConnectAsync(settings);
        return await connecting.WaitAsync(TimeSpan.FromSeconds(60));
    }

    /// <summary>Starts <c>sshd -i</c>, which serves one connection on its standard input and output.</summary>
    public Stream StartOverPipes()
    {
        string log = Path.Combine(Directory, $"inetd-{_inetd.Count}.log");
        Process process = Process.Start(Command("-i", "-f", ConfigurationFile, "-E", log))!;
        _inetd.Add(process);
        return new PipeDuplexStream(process.StandardOutput.BaseStream, process.StandardInput.BaseStream);
    }

    /// <summary>Kills every server process at once, as a crash or a pulled cable would: nothing gets to say goodbye.</summary>
    public void Kill()
    {
        foreach (Process process in _inetd.Append(_sshd))
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }

    /// <summary>Starts a server. sshd takes the first value it reads of a keyword, so <paramref name="extraConfiguration"/> wins
    /// over the fixture's own.</summary>
    public static async Task<SshdFixture> StartAsync(
        string extraConfiguration = "", string? installation = null, IReadOnlyDictionary<string, string>? variables = null)
    {
        if (OpenSsh is null)
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        string directory = System.IO.Directory.CreateTempSubdirectory("onessh-sshd-").FullName;
        string ssh = System.IO.Directory.CreateDirectory(Path.Combine(directory, "home", ".ssh")).FullName;
        string hostKey = Path.Combine(directory, "host_key");
        KeyGen("-t", "ed25519", "-N", "", "-C", "test host key", "-f", hostKey);
        KeyGen("-t", "ed25519", "-N", "", "-C", "test user key", "-f", Path.Combine(ssh, "id_ed25519"));

        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        string[] host = File.ReadAllText(hostKey + ".pub").Split(' ');
        File.WriteAllText(Path.Combine(ssh, "known_hosts"), $"[127.0.0.1]:{port} {host[0]} {host[1]}\n");
        string config = Path.Combine(directory, "sshd_config");
        File.WriteAllText(config,
            $"{extraConfiguration}\nPort {port}\nListenAddress 127.0.0.1\nHostKey {hostKey}\nPidFile {directory}/sshd.pid\n"
            + $"AuthorizedKeysFile {Path.Combine(ssh, "id_ed25519")}.pub {Path.Combine(ssh, "id_ed25519")}.authorized\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            + "LogLevel VERBOSE\n");

        ProcessStartInfo start = Command("-f", config, "-D", "-e");
        if (installation is not null)
        {
            start.FileName = Path.Combine(installation, "sbin", "sshd");
        }

        foreach ((string name, string value) in variables ?? new Dictionary<string, string>())
        {
            start.Environment[name] = value;
        }
        var fixture = new SshdFixture(directory, port, new Process { StartInfo = start });
        var listening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture._sshd.ErrorDataReceived += (_, e) =>
        {
            lock (fixture._log)
            {
                fixture._log.AppendLine(e.Data);
            }

            if (e.Data?.Contains("Server listening", StringComparison.Ordinal) != false)
            {
                listening.TrySetResult();
            }
        };
        fixture._sshd.Start();
        fixture._sshd.BeginErrorReadLine();
        await listening.Task.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.False(fixture._sshd.HasExited, fixture.Log);
        return fixture;
    }

    public async ValueTask DisposeAsync()
    {
        Kill();
        foreach (Process process in _inetd.Append(_sshd))
        {
            await process.WaitForExitAsync();
            process.Dispose();
        }

        System.IO.Directory.Delete(Directory, recursive: true);
    }

    private static ProcessStartInfo Command(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(OpenSsh!, "sbin", "sshd"), arguments)
        {
            RedirectStandardInput = arguments[0] == "-i",
            RedirectStandardOutput = arguments[0] == "-i",
            RedirectStandardError = arguments[0] != "-i",
            UseShellExecute = false,
        };
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("DISPLAY");
        return start;
    }

    internal static void KeyGen(params string[] arguments)
    {
        using Process process = Process.Start(new ProcessStartInfo(Path.Combine(OpenSsh!, "bin", "ssh-keygen"), ["-q", .. arguments]))!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }
}

/// <summary>Two pipes as one duplex stream.</summary>
internal sealed class PipeDuplexStream(Stream input, Stream output) : Stream
{
    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        input.ReadAsync(buffer, cancellationToken);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        output.WriteAsync(buffer, cancellationToken);

    public override Task FlushAsync(CancellationToken cancellationToken) => output.FlushAsync(cancellationToken);

    public override void Flush() => output.Flush();

    public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);

    public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            // Closing the server's input first ends it, which ends the read that may be waiting on the other pipe.
            output.Dispose();
            input.Dispose();
        }

        base.Dispose(disposing);
    }
}
