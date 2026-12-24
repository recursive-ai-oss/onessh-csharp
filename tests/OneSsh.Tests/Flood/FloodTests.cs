using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using OneSsh.Tests;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests.Flood;

[CollectionDefinition(nameof(FloodTests), DisableParallelization = true)]
public sealed class FloodTestsRunAlone;

/// <summary>A server with its default limits, flooded from one address by connections that stall, trickle, ask for new keys
/// forever or guess passwords, while a client from another address keeps getting in. The attackers connect from 127.0.0.2.
/// <c>ONESSH_FLOOD_SIZE</c> sets how many attacking connections each kind of flood makes (default 120), so that the same test
/// runs small beside the others and large on a machine of its own; <c>ONESSH_FLOOD_REPORT</c> names a file the figures are
/// appended to; <c>ONESSH_FLOOD_SECONDS</c> keeps each flood up for that long, logging in once a second.
/// Descriptors and the server's sockets are counted on Linux only.</summary>
// It measures the memory of the whole process, so no other test may run beside it.
[Collection(nameof(FloodTests))]
public sealed class FloodTests
{
    private static readonly int Size = int.TryParse(Environment.GetEnvironmentVariable("ONESSH_FLOOD_SIZE"), CultureInfo.InvariantCulture, out int size) ? size : 120;

    private static readonly int Seconds = int.TryParse(Environment.GetEnvironmentVariable("ONESSH_FLOOD_SECONDS"), CultureInfo.InvariantCulture, out int seconds) ? seconds : 0;

    private static readonly IPAddress Attacker = IPAddress.Parse("127.0.0.2");

    private const string Password = "correct horse";

    public static TheoryData<string> Floods() => ["stall", "trickle", "rekey", "guess"];

    [Theory]
    [MemberData(nameof(Floods))]
    public async Task AnHonestClientKeepsGettingIn(string flood)
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS has no second loopback address unless one is added.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        var audit = new Counting();
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(TestKeys.Ed25519())],
            Authenticator = SshAuthenticators.Password((user, given, _) =>
                ValueTask.FromResult(given.Span.SequenceEqual("correct horse"u8) ? new SshPrincipal(user) : null)),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = (_, _) => Task.FromResult(0),
            Audit = audit,
        };
        await using SshServerListener server = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);
        int port = server.LocalEndPoint.Port;

        // Once beforehand, so that neither the figures for memory nor for time include loading code.
        await HonestAsync(port, cancellationToken);
        long before = GC.GetTotalMemory(forceFullCollection: true);
        int descriptorsBefore = Descriptors();

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var held = new ConcurrentDictionary<Socket, byte>();
        var attackers = new List<Task>();
        for (int i = 0; i < Size; i++)
        {
            attackers.Add(AttackAsync(flood, port, held, stop.Token));
        }

        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
        int connections = held.Count;
        long memory = GC.GetTotalMemory(forceFullCollection: true) - before;

        var times = new List<double>();
        long peakMemory = memory;
        int peakDescriptors = 0, peakSockets = 0;
        var flooding = Stopwatch.StartNew();
        for (int i = 0; i < 20 || flooding.Elapsed.TotalSeconds < Seconds; i++)
        {
            peakDescriptors = Math.Max(peakDescriptors, Descriptors());
            peakSockets = Math.Max(peakSockets, ServerSockets(port));
            var clock = Stopwatch.StartNew();
            await HonestAsync(port, cancellationToken);
            times.Add(clock.Elapsed.TotalMilliseconds);
            if (i >= 19 && Seconds > 0)
            {
                peakMemory = Math.Max(peakMemory, GC.GetTotalMemory(forceFullCollection: true) - before);
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
            }
        }

        await stop.CancelAsync();
        await Task.WhenAll(attackers).WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);

        // The server recovers: it lets go of every connection, and a login works as before.
        var recovery = Stopwatch.StartNew();
        while (ServerSockets(port) > 0 && recovery.Elapsed < TimeSpan.FromSeconds(60))
        {
            await Task.Delay(100, cancellationToken);
        }

        double recoveryMs = recovery.Elapsed.TotalMilliseconds;
        int socketsAfter = ServerSockets(port);
        var last = Stopwatch.StartNew();
        await HonestAsync(port, cancellationToken);
        double loginAfter = last.Elapsed.TotalMilliseconds;
        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
        long memoryAfter = GC.GetTotalMemory(forceFullCollection: true) - before;
        int descriptorsAfter = Descriptors();

        times.Sort();
        long each = connections == 0 ? 0 : Math.Max(0, memory) / connections;
        string figures = string.Create(CultureInfo.InvariantCulture,
            $"flood={flood} attempts={Size} held={connections} refused={audit.Refused} bytes-per-held-connection={each} honest-median-ms={times[times.Count / 2]:F0} honest-worst-ms={times[^1]:F0} honest-logins={times.Count} peak-heap-growth-bytes={peakMemory} heap-growth-after-bytes={memoryAfter} descriptors-before={descriptorsBefore} descriptors-peak={peakDescriptors} descriptors-after={descriptorsAfter} server-sockets-peak={peakSockets} server-sockets-after={socketsAfter} recovery-ms={recoveryMs:F0} login-after-ms={loginAfter:F0}");
        TestContext.Current.TestOutputHelper?.WriteLine(figures);
        if (Environment.GetEnvironmentVariable("ONESSH_FLOOD_REPORT") is { Length: > 0 } report)
        {
            await File.AppendAllTextAsync(report, figures + Environment.NewLine, cancellationToken);
        }

        // One address holds no more than its share, so another is never turned away, and the share costs little. The memory
        // bound is generous: it holds both ends of each attacking connection, and every attacker, which live in this process.
        Assert.InRange(connections, 0, settings.ServerLimits.MaxStartupsBegin - 1);
        Assert.InRange(peakMemory, long.MinValue, (connections * 2L * 1024 * 1024) + (Size * 64L * 1024));
        Assert.InRange(times[^1], 0, 10_000);
        Assert.Equal(0, socketsAfter);
        Assert.InRange(descriptorsAfter, 0, descriptorsBefore + 32);
    }

    [Fact]
    public void AdmissionCountsEachSourceByItself()
    {
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(TestKeys.Ed25519())],
            Authenticator = SshAuthenticators.Password((_, _, _) => ValueTask.FromResult<SshPrincipal?>(null)),
        };
        var state = new SshServerState(settings, random: _ => 99);
        static IPEndPoint From(string address) => new(IPAddress.Parse(address), 22);
        SshServerState.Admission? Admit(string address) => state.TryAdmit(out _, From(address));

        var held = Enumerable.Range(0, 9).Select(_ => Admit("192.0.2.1")!).ToList();
        Assert.All(held, Assert.NotNull);
        Assert.Null(Admit("192.0.2.1"));
        Assert.Null(Admit("::ffff:192.0.2.1"));
        Assert.NotNull(Admit("192.0.2.2"));

        // A login or an end gives the place back.
        held[0].Authenticated();
        Assert.NotNull(Admit("192.0.2.1"));
        held[1].Dispose();
        Assert.NotNull(Admit("192.0.2.1"));

        // An IPv6 site has a whole /64 to pick addresses from.
        for (int i = 1; i <= 9; i++)
        {
            Assert.NotNull(Admit("2001:db8:0:1::" + i.ToString(CultureInfo.InvariantCulture)));
        }

        Assert.Null(Admit("2001:db8:0:1:ffff::1"));
        Assert.NotNull(Admit("2001:db8:0:2::1"));

        // Without an address nothing tells sources apart, and zero turns the limit off.
        Assert.All(Enumerable.Range(0, 20), _ => Assert.NotNull(state.TryAdmit(out string? _)));
        var open = new SshServerState(settings with { ServerLimits = new() { MaxStartupsPerSource = 0 } }, random: _ => 99);
        Assert.All(Enumerable.Range(0, 50), _ => Assert.NotNull(open.TryAdmit(out string? _, From("192.0.2.1"))));
    }

    // Both are 0 where /proc is not there.
    private static int Descriptors() => OperatingSystem.IsLinux() ? Directory.EnumerateFileSystemEntries("/proc/self/fd").Count() : 0;

    // Accepted connections the server's side still holds: established, or closed by the peer only.
    private static int ServerSockets(int port) => !OperatingSystem.IsLinux() ? 0 : File.ReadLines("/proc/net/tcp").Skip(1)
        .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        .Count(field => field[1].EndsWith(":" + port.ToString("X4", CultureInfo.InvariantCulture), StringComparison.Ordinal) && field[3] is "01" or "08");

    private static async Task HonestAsync(int port, CancellationToken cancellationToken)
    {
        await using SshConnection connection = await SshConnection.ConnectAsync(Client(port, Password), cancellationToken)
            .WaitAsync(TimeSpan.FromSeconds(20), cancellationToken);
        await using SshSession session = await connection.ExecuteAsync("true", cancellationToken);
        Assert.Equal(0, (await session.WaitForExitAsync(cancellationToken)).Status);
    }

    private static SshClientSettings Client(int port, string password) => new()
    {
        Host = "127.0.0.1",
        Port = port,
        UserName = "alice",
        Credentials = [SshCredential.Password(password)],
        HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
    };

    /// <summary>One attacker, reconnecting until told to stop. <paramref name="held"/> lists the connections the server is
    /// keeping: those that have heard its identification and have not been closed.</summary>
    private static async Task AttackAsync(string flood, int port, ConcurrentDictionary<Socket, byte> held, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.Bind(new IPEndPoint(Attacker, 0));
                await socket.ConnectAsync(IPAddress.Loopback, port, stop);
                await using var stream = new NetworkStream(socket);
                if (flood is "stall" or "trickle")
                {
                    await StallAsync(flood == "trickle", socket, stream, held, stop);
                }
                else
                {
                    await TalkAsync(flood == "guess", socket, stream, held, stop);
                }
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException)
            {
            }
            finally
            {
                held.TryRemove(socket, out _);
            }

            await Task.Delay(100, CancellationToken.None);
        }
    }

    private static async Task StallAsync(bool trickle, Socket socket, Stream stream, ConcurrentDictionary<Socket, byte> held, CancellationToken stop)
    {
        byte[] buffer = new byte[256];
        if (await stream.ReadAsync(buffer, stop) == 0)
        {
            return;
        }

        held[socket] = 0;
        ReadOnlyMemory<byte> identification = "SSH-2.0-slow\r\n"u8.ToArray();
        Task<int> read = stream.ReadAsync(buffer, stop).AsTask();
        for (int i = 0; ; i++)
        {
            if (await Task.WhenAny(read, Task.Delay(200, stop)) == read)
            {
                if (await read == 0)
                {
                    return;
                }

                read = stream.ReadAsync(buffer, stop).AsTask();
            }
            else if (trickle && i < identification.Length)
            {
                await stream.WriteAsync(identification.Slice(i, 1), stop);
            }
        }
    }

    // A client engine driven by hand: it finishes the key exchange and then asks for another for ever, or guesses passwords.
    private static async Task TalkAsync(bool guess, Socket socket, Stream stream, ConcurrentDictionary<Socket, byte> held, CancellationToken stop)
    {
        using SshEngine engine = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = "alice",
            Credentials = guess ? [.. Enumerable.Range(0, 100).Select(i => SshCredential.Password("guess " + i))] : [SshCredential.Password("unused")],
            Algorithms = TestPeer.Algorithms(RecursiveAI.OneSsh.SshRole.Client),
        });
        var clock = Stopwatch.StartNew();
        engine.Start(clock.Elapsed);
        byte[] buffer = new byte[16 * 1024];
        while (engine.Phase != SshEnginePhase.Closed)
        {
            while (engine.TryReadEvent(out SshEvent? sshEvent))
            {
                if (sshEvent is HostKeyVerificationRequired)
                {
                    engine.AcceptHostKey();
                    engine.Receive([], clock.Elapsed);
                }
                else if (sshEvent is PasswordRequired password && guess)
                {
                    engine.ProvidePassword("wrong"u8);
                    engine.Receive([], clock.Elapsed);
                }
                else if (sshEvent is KeyExchangeCompleted && !guess)
                {
                    engine.RequestKeyExchange();
                }
            }

            // For the rekey flood the password is never given, so the login waits while keys are exchanged again and again.
            if (engine.Output.Length > 0)
            {
                int length = engine.Output.Length;
                await stream.WriteAsync(engine.Output, stop);
                engine.ConsumeOutput(length);
                continue;
            }

            int read = await stream.ReadAsync(buffer, stop);
            if (read == 0)
            {
                return;
            }

            held[socket] = 0;
            engine.Receive(buffer.AsSpan(0, read), clock.Elapsed);
        }
    }

    private sealed class Counting : ISshAuditSink
    {
        private int _refused;

        public int Refused => Volatile.Read(ref _refused);

        public void Record(SshAuditEvent auditEvent)
        {
            if (auditEvent is SshRefusalAudit)
            {
                Interlocked.Increment(ref _refused);
            }
        }
    }
}
