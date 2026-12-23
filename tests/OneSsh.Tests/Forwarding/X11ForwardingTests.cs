using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using OneSsh.Tests.Server;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.X11;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>X11 forwarding from our server to our client, the test being the X client on the server's side.</summary>
public sealed class X11ForwardingTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("x11-").FullName;
    private readonly XStandIn _display;

    public X11ForwardingTests()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The server does not serve X11 on Windows.");
        }

        _display = new XStandIn(_directory);
    }

    public void Dispose()
    {
        _display?.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private SshX11Forwarding Forwarding => SshX11Forwarding.Trusted(_display.Display + ".3", _display.AuthorityFile);

    [Theory]
    [InlineData((byte)'l')]
    [InlineData((byte)'B')]
    public async Task TheDisplaysCookieTakesThePlaceOfTheSessionsOwn(byte order)
    {
        await using Run run = await Run.StartAsync(Forwarding);
        Assert.True(run.Session.IsX11Forwarded);
        Assert.EndsWith(".3", run.Environment["DISPLAY"]);
        string authority = run.Environment["XAUTHORITY"];
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(authority));
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                File.GetUnixFileMode(Path.GetDirectoryName(authority)!));
        }

        byte[] given = run.Cookie();
        Assert.NotEqual(_display.Cookie, given);

        using NetworkStream x = await run.OpenAsync(order, given, "more"u8.ToArray());

        Assert.Equal("okmore", await ReadAsync(x, 6));
        XSetup setup = Assert.Single(_display.Setups);
        Assert.Equal(order, setup.ByteOrder);
        Assert.Equal(_display.Cookie, setup.AuthorizationData);
        await x.WriteAsync("ping"u8.ToArray());
        Assert.Equal("ping", await ReadAsync(x, 4));
    }

    [Fact]
    public async Task AnyOtherSetupNeverReachesTheDisplay()
    {
        await using Run run = await Run.StartAsync(Forwarding);
        byte[] given = run.Cookie();
        byte[] wrong = [.. given];
        wrong[^1] ^= 1;
        byte[][] hostile =
        [
            Setup((byte)'l', wrong),
            Setup((byte)'l', _display.Cookie), // the real one is not the session's
            Setup((byte)'l', given[..8]),
            Setup((byte)'l', []),
            Setup((byte)'l', given, "XDM-AUTHORIZATION-1"),
            [(byte)'x', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [(byte)'B', 0, 0, 11, 0, 0, 255, 255, 0, 16, 0, 0],
            "GET / HTTP/1.1\r\n\r\n"u8.ToArray(),
        ];

        foreach (byte[] first in hostile)
        {
            using NetworkStream x = await run.ConnectAsync();
            await x.WriteAsync(first);
            await AssertClosedAsync(x);
        }

        Assert.Equal(0, _display.Connections);

        // The connection and the grant go on.
        using NetworkStream good = await run.OpenAsync((byte)'l', given);
        Assert.Equal("ok", await ReadAsync(good, 2));
    }

    [Fact]
    public async Task ConnectionsAreLimited()
    {
        await using Run run = await Run.StartAsync(Forwarding);
        byte[] given = run.Cookie();
        var open = new List<NetworkStream>();
        for (int i = 0; i < 32; i++)
        {
            NetworkStream x = await run.OpenAsync((byte)'l', given);
            Assert.Equal("ok", await ReadAsync(x, 2));
            open.Add(x);
        }

        await run.AssertRefusedAsync(given);

        Assert.Equal(32, _display.Connections);
        open.ForEach(x => x.Dispose());
    }

    [Fact]
    public async Task ASingleConnectionIsTheOnlyOne()
    {
        await using Run run = await Run.StartAsync(Forwarding with { SingleConnection = true });
        using NetworkStream x = await run.OpenAsync((byte)'l', run.Cookie());
        Assert.Equal("ok", await ReadAsync(x, 2));

        await run.AssertRefusedAsync(run.Cookie());
        await x.WriteAsync("ping"u8.ToArray());
        Assert.Equal("ping", await ReadAsync(x, 4));
    }

    [Theory]
    [InlineData("program ends")]
    [InlineData("session is closed")]
    [InlineData("connection is lost")]
    public async Task EverythingEndsWithTheSession(string how)
    {
        await using Run run = await Run.StartAsync(Forwarding);
        string directory = Path.GetDirectoryName(run.Environment["XAUTHORITY"])!;
        using NetworkStream x = await run.OpenAsync((byte)'l', run.Cookie());
        Assert.Equal("ok", await ReadAsync(x, 2));

        switch (how)
        {
            case "program ends":
                run.Release.SetResult();
                break;
            case "session is closed":
                await run.Session.DisposeAsync();
                break;
            default:
                await run.Connection.DisposeAsync();
                break;
        }

        await AssertClosedAsync(x);
        await SshRig.Until(() => !Directory.Exists(directory), "the authority file to go");
        await Assert.ThrowsAnyAsync<SocketException>(() => run.ConnectAsync());
    }

    [Fact]
    public async Task APolicyThatDoesNotGrantItLeavesTheSessionWithoutADisplay()
    {
        await using Run run = await Run.StartAsync(Forwarding, granted: false);

        Assert.False(run.Session.IsX11Forwarded);
        Assert.False(run.Environment.ContainsKey("DISPLAY"));
        Assert.False(run.Environment.ContainsKey("XAUTHORITY"));
    }

    [Fact]
    public async Task WithoutBeingAskedThereIsNoDisplayWhateverTheClientSends()
    {
        await using Run run = await Run.StartAsync(null);

        Assert.False(run.Session.IsX11Forwarded);
        Assert.False(run.Environment.ContainsKey("DISPLAY"));
        Assert.False(run.Environment.ContainsKey("XAUTHORITY"));
    }

    [Fact]
    public async Task ACopyIsLentNoDisplay()
    {
        await using Run run = await Run.StartAsync(null);
        SshClientSettings settings = run.Settings with { X11 = Forwarding };
        await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Servers.Patience);
        run.Release.SetResult();

        // The exec handler is no scp: the copy fails, after telling us what it was given.
        await Assert.ThrowsAnyAsync<Exception>(() => connection.UploadAsync(_display.AuthorityFile, "copy")).WaitAsync(Servers.Patience);

        Assert.Equal(2, run.Started.Count);
        Assert.All(run.Started, e => Assert.False(e.ContainsKey("DISPLAY")));
    }

    [Fact]
    public async Task AChannelNobodyAskedForIsRefused()
    {
        var engine = new FakeEngine();
        var settings = new SshClientSettings
        {
            Host = "example.test",
            UserName = "u",
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            X11 = Forwarding,
        };
        await using SshConnection connection =
            await SshConnection.ConnectAsync(engine, new LoopbackStream(), settings, default).WaitAsync(Servers.Patience);
        engine.Driver = connection.Driver;

        engine.Post(new ChannelOpenRequested(100, new X11OpenData("127.0.0.1", 1)));

        await SshRig.Until(() => engine.Rejected.Count == 1);
        Assert.Equal(0, _display.Connections);
    }

    private static byte[] Setup(byte order, byte[] cookie, string name = XAuthority.CookieProtocol) =>
        new XSetup(order, 11, 0, Encoding.ASCII.GetBytes(name), cookie).Encode();

    private static async Task<string> ReadAsync(Stream from, int length)
    {
        byte[] data = new byte[length];
        using var deadline = new CancellationTokenSource(Servers.Patience);
        await from.ReadExactlyAsync(data, deadline.Token);
        return Encoding.ASCII.GetString(data);
    }

    private static async Task AssertClosedAsync(Stream stream)
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        try
        {
            Assert.Equal(0, await stream.ReadAsync(new byte[1], deadline.Token));
        }
        catch (IOException)
        {
            // Reset.
        }
    }

    /// <summary>A server, a client, and a command that stays until released.</summary>
    private sealed class Run : IAsyncDisposable
    {
        private SshServerListener _listener = null!;

        public SshConnection Connection { get; private set; } = null!;

        public SshClientSettings Settings { get; private set; } = null!;

        public List<ImmutableDictionary<string, string>> Started { get; } = [];

        public SshSession Session { get; private set; } = null!;

        public ImmutableDictionary<string, string> Environment { get; private set; } = null!;

        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public static async Task<Run> StartAsync(SshX11Forwarding? x11, bool granted = true)
        {
            var run = new Run();
            var started = new TaskCompletionSource<ImmutableDictionary<string, string>>(TaskCreationOptions.RunContinuationsAsynchronously);
            SshServerSettings settings = Servers.Settings(new Recorder(), exec: async (context, stop) =>
            {
                lock (run.Started)
                {
                    run.Started.Add(context.Environment);
                }

                started.TrySetResult(context.Environment);
                await run.Release.Task.WaitAsync(stop);
                return 0;
            }) with
            {
                Policy = new SshSessionPolicy { AllowExec = true, AllowX11Forwarding = granted, AcceptEnvironment = ["*"] },
            };
            run._listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);
            run.Settings = new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = run._listener.LocalEndPoint.Port,
                UserName = "alice",
                Credentials = [SshCredential.Password("p")],
                HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            };
            run.Connection = await SshConnection.ConnectAsync(run.Settings).WaitAsync(Servers.Patience);
            var command = new SshCommand("x")
            {
                X11 = x11,
                Environment = new Dictionary<string, string> { ["DISPLAY"] = ":0", ["XAUTHORITY"] = "/dev/null" },
            };
            run.Session = await run.Connection.ExecuteAsync(command).WaitAsync(Servers.Patience);
            run.Environment = await started.Task.WaitAsync(Servers.Patience);
            return run;
        }

        private int Number => int.Parse(Environment["DISPLAY"].Split(':', '.')[1]);

        public byte[] Cookie() => XAuthority.FindCookie(
            File.ReadAllBytes(Environment["XAUTHORITY"]), Number, Encoding.UTF8.GetBytes(Dns.GetHostName()), local: true, [])!;

        public async Task<NetworkStream> ConnectAsync()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(IPAddress.Loopback, XDisplay.BasePort + Number);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

            return new NetworkStream(socket, ownsSocket: true);
        }

        public async Task<NetworkStream> OpenAsync(byte order, byte[] cookie, byte[]? more = null)
        {
            NetworkStream stream = await ConnectAsync();
            await stream.WriteAsync((byte[])[.. Setup(order, cookie), .. more ?? []]);
            return stream;
        }

        // Closed at once: it may show while connecting, while writing or on the first read.
        public async Task AssertRefusedAsync(byte[] cookie)
        {
            try
            {
                using NetworkStream x = await OpenAsync((byte)'l', cookie);
                await AssertClosedAsync(x);
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
            }
        }

        public async ValueTask DisposeAsync()
        {
            Release.TrySetResult();
            await Connection.DisposeAsync();
            await _listener.DisposeAsync();
        }
    }
}
