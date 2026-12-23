using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

/// <summary>A real <c>ssh</c> against a listening OneSsh server, on loopback with test keys. Skipped unless ONESSH_OPENSSH names an
/// OpenSSH installation.</summary>
public sealed class OpenSshServerTests : IDisposable
{
    private const string Secret = "correct horse";
    private const int Length = 1_500_000;

    private static readonly string? OpenSsh = Environment.GetEnvironmentVariable("ONESSH_OPENSSH");
    private static readonly SshPasswordHashParameters Cheap = new() { MemoryKiB = 64, Passes = 1, Parallelism = 1 };

    private readonly string _directory = Directory.CreateTempSubdirectory("onessh-server-").FullName;
    private readonly Recorder _audit = new();
    private readonly SshPasswordList _passwords = new SshPasswordList(Cheap).Add("alice", Secret);
    private readonly List<Process> _processes = [];
    private int _logs;

    public OpenSshServerTests()
    {
        if (OpenSsh is null || OperatingSystem.IsWindows())
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        KeyGen("-t", "ed25519", "-N", "", "-f", PathOf("user"));
        KeyGen("-t", "ed25519", "-N", "", "-f", PathOf("other"));
        KeyGen("-t", "ed25519", "-N", "", "-f", PathOf("host"));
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

        _passwords.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private string PathOf(string name) => Path.Combine(_directory, name);

    private static void KeyGen(params string[] arguments)
    {
        using Process process = Process.Start(new ProcessStartInfo(Path.Combine(OpenSsh!, "bin/ssh-keygen"), ["-q", .. arguments]))!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    private ISigningKey ReadKey(string name)
    {
        byte[] file = File.ReadAllBytes(PathOf(name));
        return SshKeyFile.Read(file);
    }

    // Echoes standard input to standard output, and to standard error with every bit flipped, then leaves with 7.
    private static async Task<int> Echo(SshSessionContext session, CancellationToken cancellationToken)
    {
        var buffer = new byte[20000];
        int read;
        while ((read = await session.StandardInput.ReadAsync(buffer, cancellationToken)) > 0)
        {
            await session.StandardOutput.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            for (int i = 0; i < read; i++)
            {
                buffer[i] ^= 0xFF;
            }

            await session.StandardError.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
        }

        return 7;
    }

    private SshServerSettings Settings(SshSessionHandler? exec = null, string hostKey = "host")
    {
        File.WriteAllText(PathOf("authorized_keys"), File.ReadAllText(PathOf("user.pub")));
        return new SshServerSettings
        {
            HostKeys = [new SshHostKey(ReadKey(hostKey))],
            Authenticator = SshAuthenticators.Any(SshAuthenticators.AuthorizedKeys(PathOf("authorized_keys")), _passwords),
            Policy = new SshSessionPolicy { AllowExec = true, Subsystems = ["echo"] },
            Exec = exec ?? Echo,
            Subsystems = System.Collections.Immutable.ImmutableDictionary<string, SshSessionHandler>.Empty.Add("echo", exec ?? Echo),
            Audit = _audit,
        };
    }

    private static Task<SshServerListener> Listen(SshServerSettings settings) =>
        SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);

    private sealed record Ran(int Code, byte[] Output, byte[] Error, string Log);

    private sealed class Client(Process process, Task<byte[]> output, Task<byte[]> error, string log)
    {
        public Process Process => process;

        public async Task<Ran> ExitAsync()
        {
            using var patience = new CancellationTokenSource(Servers.Patience);
            await process.WaitForExitAsync(patience.Token);
            return new Ran(process.ExitCode, await output, await error, File.Exists(log) ? File.ReadAllText(log) : "");
        }
    }

    // ssh with nothing of the user's: its own configuration, known hosts and key, and no agent. Its messages go to a log file, so
    // that standard error carries the session's bytes alone.
    private Client Ssh(int port, string[] remote, string? key = "user", string? password = null, string[]? options = null)
    {
        if (!File.Exists(PathOf("known_hosts")))
        {
            Trust(port, File.ReadAllText(PathOf("host.pub")));
        }

        string log = PathOf($"ssh-{_logs++}.log");
        var start = new ProcessStartInfo(Path.Combine(OpenSsh!, "bin/ssh"))
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        string[] arguments =
        [
            "-F", "none", "-v", "-E", log, "-p", port.ToString(System.Globalization.CultureInfo.InvariantCulture), .. options ?? [],
            "-o", $"UserKnownHostsFile={PathOf("known_hosts")}", "-o", "GlobalKnownHostsFile=none", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
        ];
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("DISPLAY");
        if (password is null)
        {
            start.ArgumentList.Add("-oBatchMode=yes");
            start.ArgumentList.Add("-i");
            start.ArgumentList.Add(PathOf(key!));
        }
        else
        {
            File.WriteAllText(PathOf("askpass"), $"#!/bin/sh\nprintf '%s\\n' '{password}'\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(PathOf("askpass"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            start.Environment["SSH_ASKPASS"] = PathOf("askpass");
            start.Environment["SSH_ASKPASS_REQUIRE"] = "force";
            start.ArgumentList.Add("-oPubkeyAuthentication=no");
            start.ArgumentList.Add("-oPreferredAuthentications=password");
        }

        foreach (string argument in (string[])["alice@127.0.0.1", .. remote])
        {
            start.ArgumentList.Add(argument);
        }

        Process process = Process.Start(start)!;
        _processes.Add(process);
        return new Client(process, Collect(process.StandardOutput.BaseStream), Collect(process.StandardError.BaseStream), log);
    }

    private static async Task<byte[]> Collect(Stream stream)
    {
        using var all = new MemoryStream();
        await stream.CopyToAsync(all);
        return all.ToArray();
    }

    private void Trust(int port, string publicKeyLine, string marker = "") =>
        File.WriteAllText(PathOf("known_hosts"), $"{marker}[127.0.0.1]:{port} {publicKeyLine}");

    private static async Task<Ran> Run(Client client, byte[]? input = null)
    {
        try
        {
            await client.Process.StandardInput.BaseStream.WriteAsync(input ?? []);
            client.Process.StandardInput.Close();
        }
        catch (IOException)
        {
            // It left without reading its input.
        }

        return await client.ExitAsync();
    }

    private static async Task Until(Func<bool> condition)
    {
        var clock = Stopwatch.StartNew();
        while (!condition())
        {
            Assert.True(clock.Elapsed < Servers.Patience, "timed out");
            await Task.Delay(20);
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AnExecAndASubsystemCarryBinaryDataBothWays(bool subsystem, bool password)
    {
        await using SshServerListener listener = await Listen(Settings());
        byte[] input = RandomNumberGenerator.GetBytes(Length);
        Client client = Ssh(
            listener.LocalEndPoint.Port,
            subsystem ? ["echo"] : ["run"],
            password: password ? Secret : null,
            // Keys are changed several times while the data flows.
            options: subsystem ? ["-s", "-oRekeyLimit=256K"] : ["-oRekeyLimit=256K"]);

        Ran ran = await Run(client, input);

        Assert.True(ran.Code == 7, ran.Log);
        Assert.Equal(input, ran.Output);
        Assert.Equal([.. input.Select(b => (byte)(b ^ 0xFF))], ran.Error);
        Assert.Contains(password ? "using \"password\"" : "using \"publickey\"", ran.Log, StringComparison.Ordinal);
        await Until(() => _audit.Events.OfType<SshSessionAudit>().Any(a => a.ExitStatus == 7));
    }

    [Fact]
    public async Task AKeyThatIsNotListedAndAWrongPasswordAreRefused()
    {
        await using SshServerListener listener = await Listen(Settings());

        Ran key = await Run(Ssh(listener.LocalEndPoint.Port, ["run"], key: "other"));
        Assert.Equal(255, key.Code);
        Assert.Contains("Permission denied (publickey,password).", key.Log, StringComparison.Ordinal);

        // More prompts than the server allows attempts.
        Ran attempts = await Run(Ssh(listener.LocalEndPoint.Port, ["run"], password: "wrong", options: ["-oNumberOfPasswordPrompts=20"]));
        Assert.Equal(255, attempts.Code);
        Assert.Contains(":14: too many authentication failures", attempts.Log, StringComparison.Ordinal);
        Assert.Empty(_audit.Events.OfType<SshSessionAudit>());
    }

    [Theory]
    [InlineData("exec denied")]
    [InlineData("unlisted subsystem")]
    public async Task WhatThePolicyDoesNotGrantIsRefused(string what)
    {
        SshServerSettings settings = Settings();
        if (what == "exec denied")
        {
            settings = settings with { Policy = settings.Policy with { AllowExec = false } };
        }

        await using SshServerListener listener = await Listen(settings);
        Ran ran = await Run(what == "exec denied"
            ? Ssh(listener.LocalEndPoint.Port, ["run"])
            : Ssh(listener.LocalEndPoint.Port, ["sftp"], options: ["-s"]));

        Assert.Equal(255, ran.Code);
        Assert.Contains(what == "exec denied" ? "exec request failed on channel 0" : "subsystem request failed on channel 0", ran.Log + System.Text.Encoding.UTF8.GetString(ran.Error), StringComparison.Ordinal);
        Assert.Empty(ran.Output);
        await Until(() => _audit.Events.OfType<SshRefusalAudit>().Any(a => a.PrincipalName == "alice"));
    }

    [Fact]
    public async Task TheGraceTimeEndsALoginThatDoesNotFinish()
    {
        SshServerSettings settings = Settings() with
        {
            Limits = SshLimits.Default with { AuthenticationTimeout = TimeSpan.FromSeconds(3) },
            Authenticator = new Answering(async _ =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan);
                return SshAuthenticationResult.Reject;
            }),
        };
        await using SshServerListener listener = await Listen(settings);

        Ran ran = await Run(Ssh(listener.LocalEndPoint.Port, ["run"], password: Secret));

        Assert.Equal(255, ran.Code);
        Assert.Contains("authentication timed out", ran.Log, StringComparison.Ordinal);
        await Until(() => _audit.Refused("grace time"));
    }

    [Theory]
    [InlineData("ed25519", "ssh-ed25519")]
    [InlineData("ecdsa", "ecdsa-sha2-nistp256")]
    [InlineData("rsa", "rsa-sha2-512")]
    [InlineData("rsa", "rsa-sha2-256")]
    [InlineData("ed25519", "ssh-ed25519-cert-v01@openssh.com")]
    public async Task SshAcceptsTheHostKeySignature(string type, string algorithm)
    {
        bool certified = algorithm.Contains("-cert-", StringComparison.Ordinal);
        KeyGen("-t", type, "-N", "", "-f", PathOf("server"));
        SshCertificate? certificate = null;
        if (certified)
        {
            KeyGen("-t", "ed25519", "-N", "", "-f", PathOf("ca"));
            KeyGen("-s", PathOf("ca"), "-h", "-I", "host", "-n", "127.0.0.1", PathOf("server.pub"));
            certificate = SshCertificate.ParseLine(File.ReadAllText(PathOf("server-cert.pub")));
        }

        SshServerSettings settings = Settings() with { HostKeys = [new SshHostKey(ReadKey("server"), certificate)] };
        await using SshServerListener listener = await Listen(settings);
        Trust(listener.LocalEndPoint.Port, File.ReadAllText(PathOf(certified ? "ca.pub" : "server.pub")), certified ? "@cert-authority " : "");

        Ran ran = await Run(Ssh(listener.LocalEndPoint.Port, ["run"], options: [$"-oHostKeyAlgorithms={algorithm}"]), [1, 2, 3]);

        Assert.True(ran.Code == 7, ran.Log);
        Assert.Contains($"kex: host key algorithm: {algorithm}", ran.Log, StringComparison.Ordinal);
        if (certified)
        {
            Assert.Contains("Server host certificate:", ran.Log, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ADrainLetsTheExitStatusArriveBeforeItDisconnects()
    {
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using SshServerListener listener = await Listen(Settings(async (session, cancellationToken) =>
        {
            running.SetResult();
            await finish.Task.WaitAsync(cancellationToken);
            await session.StandardOutput.WriteAsync(new byte[100_000], cancellationToken);
            return 9;
        }));
        Task<Ran> ran = Run(Ssh(listener.LocalEndPoint.Port, ["run"]));
        await running.Task.WaitAsync(Servers.Patience);

        Task drained = listener.DrainAsync();
        finish.SetResult();

        Ran result = await ran;
        Assert.True(result.Code == 9, result.Log);
        Assert.Equal(100_000, result.Output.Length);
        await drained.WaitAsync(Servers.Patience);
    }

    private sealed class Owned : IAsyncDisposable
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _count);
            return default;
        }
    }

    private sealed class Lease : IDisposable
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Dispose() => Interlocked.Increment(ref _count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheAdmissionAndTheStateAreReleasedOnceAndAHandlerHearsThatTheClientIsGone(bool kill)
    {
        var state = new Owned();
        var lease = new Lease();
        var seen = new ConcurrentQueue<object?>();
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SshServerSettings settings = Settings(async (session, cancellationToken) =>
        {
            seen.Enqueue(session.Principal.State);
            running.SetResult();
            if (kill)
            {
                using CancellationTokenRegistration registration = cancellationToken.Register(cancelled.SetResult);
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            return 0;
        }) with
        {
            Authenticator = new Answering(_ => ValueTask.FromResult(
                SshAuthenticationResult.Accept(new SshPrincipal("alice") { State = state }))),
            AdmitConnection = (_, _) => ValueTask.FromResult<IDisposable?>(lease),
        };
        await using SshServerListener listener = await Listen(settings);
        Client client = Ssh(listener.LocalEndPoint.Port, ["run"], password: Secret);
        await running.Task.WaitAsync(Servers.Patience);
        if (kill)
        {
            Assert.Equal((0, 0), (state.Count, lease.Count));
            client.Process.Kill();
            await cancelled.Task.WaitAsync(Servers.Patience);
        }
        else
        {
            Ran ran = await Run(client);
            Assert.True(ran.Code == 0, ran.Log);
        }

        await Until(() => state.Count > 0 && lease.Count > 0);
        await listener.StopAsync().WaitAsync(Servers.Patience);
        Assert.Equal((1, 1), (state.Count, lease.Count));
        Assert.Same(state, Assert.Single(seen));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AListenerStopsWhileAHandlerIgnoresItsCancellation(bool dispose)
    {
        var state = new Owned();
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        SshServerSettings settings = Settings((_, _) =>
        {
            running.SetResult();
            return finish.Task;
        }) with
        {
            Authenticator = new Answering(_ => ValueTask.FromResult(
                SshAuthenticationResult.Accept(new SshPrincipal("alice") { State = state }))),
        };
        SshServerListener listener = await Listen(settings);
        Client client = Ssh(listener.LocalEndPoint.Port, ["run"], password: Secret);
        await running.Task.WaitAsync(Servers.Patience);

        if (dispose)
        {
            await listener.DisposeAsync().AsTask().WaitAsync(Servers.Patience);
        }
        else
        {
            using var impatient = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => listener.StopAsync(impatient.Token))
                .WaitAsync(Servers.Patience);
        }

        // The client is cut off, and the handler still holds the state.
        Assert.Equal(255, (await client.ExitAsync()).Code);
        Assert.Equal(0, state.Count);
        finish.SetResult(0);
        await Until(() => state.Count == 1);
        await listener.DisposeAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ANormalExitOfSshIsNotAnErrorFromServe(bool rekeying)
    {
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        SshServerSettings settings = Settings();
        Client client = Ssh(
            ((IPEndPoint)tcp.LocalEndpoint).Port, ["run"], options: rekeying ? ["-oRekeyLimit=64K"] : []);
        Task<Ran> ran = Run(client, new byte[rekeying ? Length : 3]);
        using Socket socket = await tcp.AcceptSocketAsync();

        await SshServer.ServeAsync(new NetworkStream(socket), settings).WaitAsync(Servers.Patience);

        Ran result = await ran;
        Assert.True(result.Code == 7, result.Log);
        await Until(() => _audit.Events.OfType<SshSessionAudit>().Any(a => a.ExitStatus == 7));
    }
}
