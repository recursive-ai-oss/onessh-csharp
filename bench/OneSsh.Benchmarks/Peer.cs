using System.Net;
using Renci.SshNet;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Benchmarks;

/// <summary>The algorithms both sides are held to. Written <c>kex|host key|cipher|MAC</c>; an AEAD cipher ignores the MAC.</summary>
internal sealed record Suite(string KeyExchange, string HostKey, string Cipher, string Mac)
{
    public static Suite Parse(string text)
    {
        string[] parts = text.Split('|');
        return new Suite(parts[0], parts[1], parts[2], parts[3]);
    }
}

/// <summary>One library under test, logged in to the local server, through its public API only.</summary>
internal abstract class Peer : IAsyncDisposable
{
    public const string OneSsh = "OneSsh";
    public const string SshNet = "SSH.NET";

    public static async Task<Peer> ConnectAsync(string library, Suite suite, bool logged = false)
    {
        int port = logged ? TestServer.LoggedPort : TestServer.Port;
        return library == OneSsh ? await OneSshPeer.OpenAsync(suite, port) : await SshNetPeer.OpenAsync(suite, port);
    }

    /// <summary>Logs in once to the verbose server and fails unless its log names the algorithms asked for.</summary>
    public static async Task CheckNegotiationAsync(string library, Suite suite)
    {
        _ = TestServer.Directory;
        long start = File.Exists(TestServer.LogFile) ? new FileInfo(TestServer.LogFile).Length : 0;
        await using (Peer peer = await ConnectAsync(library, suite, logged: true))
        {
            await peer.RunAsync("true");
        }

        using var log = new FileStream(TestServer.LogFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        log.Position = start;
        string text = await new StreamReader(log).ReadToEndAsync();
        bool aead = suite.Cipher.Contains("gcm", StringComparison.Ordinal) || suite.Cipher.StartsWith("chacha", StringComparison.Ordinal);
        foreach (string expected in new[]
        {
            $"kex: algorithm: {suite.KeyExchange}", $"kex: host key algorithm: {suite.HostKey}",
            $"cipher: {suite.Cipher} MAC: {(aead ? "<implicit>" : suite.Mac)} ",
        })
        {
            if (!text.Contains(expected, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{library} did not negotiate '{expected}'.");
            }
        }
    }

    public abstract Task RunAsync(string command);

    /// <summary>Runs a command and returns how many bytes of standard output it wrote.</summary>
    public abstract Task<long> DownloadAsync(string command);

    /// <summary>Writes <paramref name="length"/> bytes, a block at a time, to a command's standard input.</summary>
    public abstract Task UploadAsync(string command, byte[] block, long length);

    /// <summary>Forwards a loopback port through the server and returns it.</summary>
    public abstract Task<int> ForwardAsync(int destinationPort);

    public abstract Task ScpUploadAsync(byte[] content, string remotePath);

    public abstract Task<long> ScpDownloadAsync(string remotePath);

    public abstract Task ScpUploadDirectoryAsync(string localPath, string remotePath);

    public abstract Task ScpDownloadDirectoryAsync(string remotePath, string localPath);

    public abstract ValueTask DisposeAsync();
}

internal sealed class OneSshPeer(SshConnection connection) : Peer
{
    private static readonly Lazy<RecursiveAI.OneCrypto.Keys.ISigningKey> Key =
        new(() => SshKeyFile.Read(File.ReadAllBytes(TestServer.UserKey)));

    private SshForward? _forward;

    public static async Task<Peer> OpenAsync(Suite suite, int port) => new OneSshPeer(await SshConnection.ConnectAsync(new SshClientSettings
    {
        Host = "127.0.0.1",
        Port = port,
        UserName = Environment.UserName,
        Credentials = [SshCredential.Key(Key.Value)],
        HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(TestServer.Fingerprint(suite.HostKey)),
        Algorithms = SshAlgorithms.Default(SshRole.Client) with
        {
            KeyExchange = [suite.KeyExchange],
            HostKey = [suite.HostKey],
            Ciphers = [suite.Cipher],
            Macs = [suite.Mac],
        },
    }));

    public override async Task RunAsync(string command) => (await connection.RunAsync(command)).EnsureSuccess();

    public override async Task<long> DownloadAsync(string command)
    {
        await using SshSession session = await connection.ExecuteAsync(command);
        var sink = new CountingStream();
        await session.StandardOutput.CopyToAsync(sink);
        await session.WaitForExitAsync();
        return sink.Count;
    }

    public override async Task UploadAsync(string command, byte[] block, long length)
    {
        await using SshSession session = await connection.ExecuteAsync(command);
        await using (Stream input = session.StandardInput)
        {
            for (long left = length; left > 0; left -= block.Length)
            {
                await input.WriteAsync(block.AsMemory(0, (int)Math.Min(left, block.Length)));
            }
        }

        await session.WaitForExitAsync();
    }

    public override async Task<int> ForwardAsync(int destinationPort)
    {
        _forward = await connection.ForwardLocalAsync(new IPEndPoint(IPAddress.Loopback, 0), "127.0.0.1", destinationPort);
        return _forward.BoundPort;
    }

    public override Task ScpUploadAsync(byte[] content, string remotePath) =>
        connection.UploadAsync(new MemoryStream(content, writable: false), content.Length, remotePath);

    public override async Task<long> ScpDownloadAsync(string remotePath)
    {
        var sink = new CountingStream();
        await connection.DownloadAsync(remotePath, sink);
        return sink.Count;
    }

    public override Task ScpUploadDirectoryAsync(string localPath, string remotePath) =>
        connection.UploadAsync(localPath, remotePath, new ScpOptions { Recursive = true });

    public override Task ScpDownloadDirectoryAsync(string remotePath, string localPath) =>
        connection.DownloadAsync(remotePath, localPath, new ScpOptions { Recursive = true });

    public override async ValueTask DisposeAsync()
    {
        if (_forward is not null)
        {
            await _forward.DisposeAsync();
        }

        await connection.DisposeAsync();
    }
}

internal sealed class SshNetPeer(SshClient client) : Peer
{
    private static readonly Lazy<PrivateKeyFile> Key = new(() => new PrivateKeyFile(TestServer.UserKey));

    private ScpClient? _scp;
    private ForwardedPortLocal? _forward;

    private ScpClient Scp => _scp!;

    public static ConnectionInfo Info(Suite suite, int port)
    {
        var info = new ConnectionInfo("127.0.0.1", port, Environment.UserName,
            new PrivateKeyAuthenticationMethod(Environment.UserName, Key.Value));
        Keep(info.KeyExchangeAlgorithms, suite.KeyExchange);
        Keep(info.HostKeyAlgorithms, suite.HostKey);
        Keep(info.Encryptions, suite.Cipher);
        if (info.HmacAlgorithms.ContainsKey(suite.Mac))
        {
            Keep(info.HmacAlgorithms, suite.Mac);
        }

        return info;
    }

    public static async Task<Peer> OpenAsync(Suite suite, int port)
    {
        ConnectionInfo info = Info(suite, port);
        var client = new SshClient(info);
        Trust(client, suite);
        await client.ConnectAsync(CancellationToken.None);
        return new SshNetPeer(client);
    }

    public override async Task RunAsync(string command)
    {
        using Renci.SshNet.SshCommand run = client.CreateCommand(command);
        await run.ExecuteAsync();
        if (run.ExitStatus != 0)
        {
            throw new InvalidOperationException($"'{command}' failed.");
        }
    }

    public override async Task<long> DownloadAsync(string command)
    {
        using Renci.SshNet.SshCommand run = client.CreateCommand(command);
        Task running = run.ExecuteAsync();
        var sink = new CountingStream();
        await run.OutputStream.CopyToAsync(sink);
        await running;
        return sink.Count;
    }

    public override async Task UploadAsync(string command, byte[] block, long length)
    {
        using Renci.SshNet.SshCommand run = client.CreateCommand(command);
        Task running = run.ExecuteAsync();
        await using (Stream input = run.CreateInputStream())
        {
            for (long left = length; left > 0; left -= block.Length)
            {
                await input.WriteAsync(block.AsMemory(0, (int)Math.Min(left, block.Length)));
            }
        }

        await running;
    }

    public override Task<int> ForwardAsync(int destinationPort)
    {
        _forward = new ForwardedPortLocal("127.0.0.1", 0, "127.0.0.1", (uint)destinationPort);
        client.AddForwardedPort(_forward);
        _forward.Start();
        return Task.FromResult((int)_forward.BoundPort);
    }

    /// <summary>SSH.NET's scp client has a connection of its own; open it before timing.</summary>
    public async Task OpenScpAsync(Suite suite)
    {
        // SSH.NET marks its scp client obsolete for how it quotes paths; it is still what its users have, and our paths are our own.
#pragma warning disable CS0618
        _scp = new ScpClient(Info(suite, TestServer.Port));
#pragma warning restore CS0618
        Trust(_scp, suite);
        await _scp.ConnectAsync(CancellationToken.None);
    }

    public override Task ScpUploadAsync(byte[] content, string remotePath)
    {
        Scp.Upload(new MemoryStream(content, writable: false), remotePath);
        return Task.CompletedTask;
    }

    public override Task<long> ScpDownloadAsync(string remotePath)
    {
        var sink = new CountingStream();
        Scp.Download(remotePath, sink);
        return Task.FromResult(sink.Count);
    }

    public override Task ScpUploadDirectoryAsync(string localPath, string remotePath)
    {
        Scp.Upload(new DirectoryInfo(localPath), remotePath);
        return Task.CompletedTask;
    }

    public override Task ScpDownloadDirectoryAsync(string remotePath, string localPath)
    {
        Scp.Download(remotePath, new DirectoryInfo(localPath));
        return Task.CompletedTask;
    }

    public override ValueTask DisposeAsync()
    {
        _forward?.Dispose();
        _scp?.Dispose();
        client.Dispose();
        return ValueTask.CompletedTask;
    }

    private static void Trust(BaseClient client, Suite suite)
    {
        string pin = TestServer.Fingerprint(suite.HostKey)["SHA256:".Length..];
        client.HostKeyReceived += (_, e) => e.CanTrust = e.FingerPrintSHA256 == pin;
    }

    private static void Keep<TValue>(IDictionary<string, TValue> algorithms, string name)
    {
        if (!algorithms.ContainsKey(name))
        {
            throw new NotSupportedException($"SSH.NET has no {name}.");
        }

        foreach (string other in algorithms.Keys.Where(key => key != name).ToArray())
        {
            algorithms.Remove(other);
        }
    }
}

/// <summary>Takes bytes and keeps only their number.</summary>
internal sealed class CountingStream : Stream
{
    public long Count { get; private set; }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => Count;

    public override long Position { get => Count; set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count) => Count += count;

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Count += buffer.Length;
        return ValueTask.CompletedTask;
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}
