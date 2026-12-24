using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using BenchmarkDotNet.Attributes;

namespace RecursiveAI.OneSsh.Benchmarks;

// Every row is a case run by each library that has it. OpenSSH's own client appears as information where a whole process can be
// compared fairly; its time includes starting the process.
public static class Cases
{
    public const string OpenSshClient = "OpenSSH";
    internal const string Ed25519 = "ssh-ed25519";
    internal const string Curve = "curve25519-sha256";
    internal const string Gcm = "aes128-gcm@openssh.com";
    internal const string Mac = "hmac-sha2-256";
    internal const string Base = Curve + "|" + Ed25519 + "|" + Gcm + "|" + Mac;

    private static readonly string[] HostKeyTypes = ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-256", "rsa-sha2-512"];

    // ONESSH_BENCH_CASE keeps only the cases whose name contains it.
    private static IEnumerable<string> Chosen(IEnumerable<string> cases) =>
        cases.Where(c => c.Contains(Environment.GetEnvironmentVariable("ONESSH_BENCH_CASE") ?? "", StringComparison.Ordinal));

    public static IEnumerable<string> KeyExchanges => Chosen(AllKeyExchanges);

    private static IEnumerable<string> AllKeyExchanges => new[]
    {
        "mlkem768x25519-sha256", "sntrup761x25519-sha512", Curve, "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha256",
        "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    }.Select(kex => $"{kex}|{Ed25519}|{Gcm}|{Mac}")
    .Concat(HostKeyTypes
        .Select(hostKey => $"{Curve}|{hostKey}|{Gcm}|{Mac}"));

    public static IEnumerable<string> Ciphers => Chosen(AllCiphers);

    private static IEnumerable<string> AllCiphers => new[]
    {
        (Gcm, Mac), ("aes256-gcm@openssh.com", Mac), ("chacha20-poly1305@openssh.com", Mac),
        ("aes128-ctr", "hmac-sha2-256-etm@openssh.com"), ("aes128-ctr", "hmac-sha2-256"),
        ("aes128-ctr", "hmac-sha2-512-etm@openssh.com"), ("aes128-ctr", "hmac-sha2-512"), ("aes128-ctr", "hmac-sha1"),
        ("aes192-ctr", "hmac-sha2-256"), ("aes256-ctr", "hmac-sha2-256-etm@openssh.com"),
        ("aes128-cbc", "hmac-sha2-256"), ("aes256-cbc", "hmac-sha2-256"), ("3des-cbc", "hmac-sha1"),
    }.Select(pair => $"{Curve}|{Ed25519}|{pair.Item1}|{pair.Item2}");

    public static IEnumerable<string> ForwardCiphers => Chosen(new[] { Gcm, "chacha20-poly1305@openssh.com", "aes128-ctr" }
        .Select(cipher => $"{Curve}|{Ed25519}|{cipher}|hmac-sha2-256-etm@openssh.com"));

    internal static string[] OpenSshArguments(Suite suite, int port, string command) =>
    [
        "-F", "none", "-p", port.ToString(), "-i", TestServer.UserKey, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        "-o", "KexAlgorithms=" + suite.KeyExchange, "-o", "HostKeyAlgorithms=" + suite.HostKey,
        "-o", "Ciphers=" + suite.Cipher, "-o", "MACs=" + suite.Mac, "127.0.0.1", command,
    ];

    /// <summary>Runs <c>ssh</c>, feeding it <paramref name="input"/> bytes and discarding what it writes.</summary>
    internal static async Task RunOpenSshAsync(string[] arguments, byte[]? block = null, long input = 0)
    {
        var start = new ProcessStartInfo(Path.Combine(TestServer.OpenSsh, "bin", "ssh")) { RedirectStandardInput = true, RedirectStandardOutput = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        Task reading = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, 64 * 1024);
        for (long left = input; left > 0; left -= block!.Length)
        {
            await process.StandardInput.BaseStream.WriteAsync(block.AsMemory(0, (int)Math.Min(left, block!.Length)));
        }

        process.StandardInput.Close();
        await reading;
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"ssh exited {process.ExitCode}.");
        }
    }
}

/// <summary>TCP connect, key exchange, host key check, public key login and disconnect.</summary>
public class ConnectBenchmarks
{
    private Suite _suite = null!;

    // How long ending each connection took: part of the timed call, and for OneSsh it includes waiting for the server to close.
    private readonly List<double> _disposal = [];

    [ParamsSource(typeof(Cases), nameof(Cases.KeyExchanges))]
    public string Case { get; set; } = "";

    [Params(Peer.OneSsh, Peer.SshNet, Cases.OpenSshClient)]
    public string Library { get; set; } = "";

    [GlobalSetup]
    public async Task Setup()
    {
        _suite = Suite.Parse(Case);
        if (Library != Cases.OpenSshClient)
        {
            await Peer.CheckNegotiationAsync(Library, _suite);
        }
    }

    [GlobalCleanup]
    public void ReportDisposal()
    {
        if (_disposal.Count > 0)
        {
            _disposal.Sort();
            Console.WriteLine(FormattableString.Invariant(
                $"disposal | {Case} | {Library} | median {_disposal[_disposal.Count / 2]:F2} ms | longest {_disposal[^1]:F2} ms | calls {_disposal.Count}"));
        }
    }

    [Benchmark]
    public async Task Connect()
    {
        if (Library == Cases.OpenSshClient)
        {
            // ssh has no way to only log in: this includes running an empty command.
            await Cases.RunOpenSshAsync(Cases.OpenSshArguments(_suite, TestServer.Port, "true"));
            return;
        }

        Peer peer = await Peer.ConnectAsync(Library, _suite);
        long start = Stopwatch.GetTimestamp();
        await peer.DisposeAsync();
        _disposal.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
    }
}

/// <summary>Commands on a connection that is already open.</summary>
public class ExecBenchmarks
{
    private Peer _peer = null!;

    [Params(1, 32)]
    public int Concurrent { get; set; }

    [Params(Peer.OneSsh, Peer.SshNet)]
    public string Library { get; set; } = "";

    [GlobalSetup]
    public async Task Setup() => _peer = await Peer.ConnectAsync(Library, Suite.Parse(Cases.Base));

    [GlobalCleanup]
    public async Task Cleanup() => await _peer.DisposeAsync();

    [Benchmark]
    public Task Exec() => Concurrent == 1 ? _peer.RunAsync("true") : Task.WhenAll(Enumerable.Range(0, Concurrent).Select(_ => _peer.RunAsync("true")));
}

/// <summary>A command's standard output (down) or standard input (up) on an open connection.</summary>
public class BulkBenchmarks
{
    private readonly byte[] _block = new byte[32 * 1024];
    private Suite _suite = null!;
    private Peer? _peer;

    [ParamsSource(typeof(Cases), nameof(Cases.Ciphers))]
    public string Case { get; set; } = "";

    [Params(64 * 1024, 32 * 1024 * 1024)]
    public int Size { get; set; }

    [Params(Peer.OneSsh, Peer.SshNet, Cases.OpenSshClient)]
    public string Library { get; set; } = "";

    [GlobalSetup]
    public async Task Setup()
    {
        _suite = Suite.Parse(Case);
        Random.Shared.NextBytes(_block);
        if (Library != Cases.OpenSshClient)
        {
            await Peer.CheckNegotiationAsync(Library, _suite);
            _peer = await Peer.ConnectAsync(Library, _suite);
        }
    }

    [GlobalCleanup]
    public async Task Cleanup()
    {
        if (_peer is not null)
        {
            await _peer.DisposeAsync();
        }
    }

    [Benchmark]
    public async Task Download()
    {
        string command = $"head -c {Size} /dev/zero";
        if (_peer is null)
        {
            await Cases.RunOpenSshAsync(Cases.OpenSshArguments(_suite, TestServer.Port, command));
        }
        else if (await _peer.DownloadAsync(command) != Size)
        {
            throw new InvalidOperationException("Bytes went missing.");
        }
    }

    [Benchmark]
    public Task Upload() => _peer is null
        ? Cases.RunOpenSshAsync(Cases.OpenSshArguments(_suite, TestServer.Port, $"test $(wc -c) -eq {Size}"), _block, Size)
        : _peer.UploadAsync($"test $(wc -c) -eq {Size}", _block, Size);
}

/// <summary>Through a local forward to an echo server in this process.</summary>
public class ForwardBenchmarks : IDisposable
{
    private const int Volume = 16 * 1024 * 1024;
    private const int Exchanges = 100;
    private readonly byte[] _block = new byte[32 * 1024];
    private readonly byte[] _received = new byte[64 * 1024];
    private TcpListener? _echo;
    private Peer _peer = null!;
    private TcpClient _client = null!;
    private NetworkStream _stream = null!;

    [ParamsSource(typeof(Cases), nameof(Cases.ForwardCiphers))]
    public string Case { get; set; } = "";

    [Params(Peer.OneSsh, Peer.SshNet)]
    public string Library { get; set; } = "";

    [GlobalSetup]
    public async Task Setup()
    {
        Suite suite = Suite.Parse(Case);
        _echo = new TcpListener(IPAddress.Loopback, 0);
        _echo.Start();
        _ = EchoAsync(_echo);
        await Peer.CheckNegotiationAsync(Library, suite);
        _peer = await Peer.ConnectAsync(Library, suite);
        int port = await _peer.ForwardAsync(((IPEndPoint)_echo.LocalEndpoint).Port);
        _client = new TcpClient { NoDelay = true };
        await _client.ConnectAsync(IPAddress.Loopback, port);
        _stream = _client.GetStream();
    }

    [GlobalCleanup]
    public async Task Cleanup()
    {
        _client.Dispose();
        await _peer.DisposeAsync();
        _echo?.Stop();
    }

    /// <summary>16 MiB out and back.</summary>
    [Benchmark]
    public async Task Throughput()
    {
        Task reading = ReadAsync(Volume);
        for (int sent = 0; sent < Volume; sent += _block.Length)
        {
            await _stream.WriteAsync(_block);
        }

        await reading;
    }

    /// <summary>100 small messages, each answered before the next.</summary>
    [Benchmark]
    public async Task RoundTrips()
    {
        for (int i = 0; i < Exchanges; i++)
        {
            await _stream.WriteAsync(_block.AsMemory(0, 64));
            await ReadAsync(64);
        }
    }

    public void Dispose()
    {
        _client?.Dispose();
        _echo?.Dispose();
        GC.SuppressFinalize(this);
    }

    private async Task ReadAsync(int count)
    {
        while (count > 0)
        {
            int read = await _stream.ReadAsync(_received);
            count -= read > 0 ? read : throw new EndOfStreamException();
        }
    }

    private static async Task EchoAsync(TcpListener listener)
    {
        try
        {
            while (true)
            {
                Socket socket = await listener.AcceptSocketAsync();
                socket.NoDelay = true;
                _ = Task.Run(async () =>
                {
                    await using var stream = new NetworkStream(socket, ownsSocket: true);
                    await stream.CopyToAsync(stream, 64 * 1024);
                });
            }
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // The listener was stopped.
        }
    }
}

/// <summary>Classic scp: one large file, and a directory of small ones.</summary>
public class ScpBenchmarks
{
    private const int Large = 32 * 1024 * 1024;
    private const int Files = 100;
    private const int Small = 4 * 1024;
    private readonly byte[] _content = new byte[Large];
    private string _local = "";
    private string _remote = "";
    private Peer _peer = null!;

    [Params(Peer.OneSsh, Peer.SshNet)]
    public string Library { get; set; } = "";

    [GlobalSetup]
    public async Task Setup()
    {
        Suite suite = Suite.Parse(Cases.Base);
        Random.Shared.NextBytes(_content);
        string root = Path.Combine(TestServer.Directory, "scp-" + Library);
        _local = Path.Combine(root, "local");
        _remote = Path.Combine(root, "remote");
        foreach (string directory in new[] { Path.Combine(_local, "many"), Path.Combine(_local, "back"), _remote, Path.Combine(_remote, "many") })
        {
            System.IO.Directory.CreateDirectory(directory);
        }

        for (int i = 0; i < Files; i++)
        {
            await File.WriteAllBytesAsync(Path.Combine(_local, "many", $"file{i:D3}"), _content.AsMemory(0, Small));
        }

        await File.WriteAllBytesAsync(Path.Combine(_remote, "large"), _content);
        _peer = await Peer.ConnectAsync(Library, suite);
        if (_peer is SshNetPeer other)
        {
            await other.OpenScpAsync(suite);
        }

        await UploadMany();
    }

    [GlobalCleanup]
    public async Task Cleanup() => await _peer.DisposeAsync();

    [Benchmark]
    public Task UploadLarge() => _peer.ScpUploadAsync(_content, _remote + "/uploaded");

    [Benchmark]
    public async Task DownloadLarge()
    {
        if (await _peer.ScpDownloadAsync(_remote + "/large") != Large)
        {
            throw new InvalidOperationException("Bytes went missing.");
        }
    }

    [Benchmark]
    public Task UploadMany() => _peer.ScpUploadDirectoryAsync(Path.Combine(_local, "many"), _remote + "/many");

    [Benchmark]
    public Task DownloadMany() => _peer.ScpDownloadDirectoryAsync(_remote + "/many", Path.Combine(_local, "back"));
}
