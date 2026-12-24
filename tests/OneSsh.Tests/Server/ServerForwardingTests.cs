using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Protocol.Connection;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

public class ForwardAddressTests
{
    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("172.32.0.1", true)]
    [InlineData("2606:4700::1111", true)]
    [InlineData("64:ff9b::808:808", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("127.0.0.2", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("::", false)]
    [InlineData("::1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("::127.0.0.1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00:ec2::254", false)]
    [InlineData("ff02::1", false)]
    [InlineData("64:ff9b::a9fe:a9fe", false)]
    [InlineData("64:ff9b:1::1", false)]
    [InlineData("2002:7f00:1::1", false)]
    public void OnlyPublicAddressesArePublic(string address, bool expected) =>
        Assert.Equal(expected, ForwardAddresses.IsPublic(IPAddress.Parse(address)));

    [Theory]
    [InlineData("db.example", "db.example", false, "10.0.0.5", false)]
    [InlineData("db.example", "db.example", true, "10.0.0.5", true)]
    [InlineData("*.example", "db.example", false, "169.254.169.254", false)]
    [InlineData("db.example", "db.example", false, "93.184.215.14", true)]
    [InlineData("db.example", "db.example", false, "192.0.2.77", true)]
    [InlineData("*", "db.example", false, "10.0.0.5", true)]
    [InlineData("localhost", "localhost", false, "127.0.0.1", true)]
    [InlineData("localhost", "localhost", false, "10.0.0.5", false)]
    [InlineData("evil.example", "evil.example", false, "127.0.0.1", false)]
    [InlineData("127.1", "127.1", false, "127.0.0.1", false)]
    public void AGrantForANameDoesNotReachInside(string rule, string name, bool trusted, string address, bool expected) =>
        Assert.Equal(expected, ForwardAddresses.Permits(
            [new SshForwardRule(rule, 80) { AllowNonPublicAddresses = trusted }], name, 80, IPAddress.Parse(address), () => new HashSet<IPAddress>()));

    [Fact]
    public void AnAddressGrantedAsWrittenIsReachedThroughAName() =>
        Assert.True(ForwardAddresses.Permits(
            [new SshForwardRule("db.example", 80), new SshForwardRule("10.0.0.5", 80)], "db.example", 80, IPAddress.Parse("10.0.0.5"),
            () => new HashSet<IPAddress>()));

    [Fact]
    public void ThisHostsOwnAddressesAreNotPublic() =>
        Assert.False(ForwardAddresses.Permits(
            [new SshForwardRule("db.example", 80)], "db.example", 80, IPAddress.Parse("93.184.215.14"),
            () => new HashSet<IPAddress> { IPAddress.Parse("93.184.215.14") }));

    [Theory]
    [InlineData("", false, "127.0.0.1 ::1")]
    [InlineData("0.0.0.0", false, "127.0.0.1")]
    [InlineData("::", false, "127.0.0.1 ::1")]
    [InlineData("192.0.2.1", false, "127.0.0.1")]
    [InlineData("example.com", false, "127.0.0.1 ::1")]
    [InlineData("", true, "0.0.0.0 ::")]
    [InlineData("localhost", true, "127.0.0.1 ::1")]
    [InlineData("192.0.2.1", true, "192.0.2.1")]
    [InlineData("example.com", true, null)]
    public void OnlyGatewayPortsListenBeyondLoopback(string asked, bool gatewayPorts, string? expected) =>
        Assert.Equal(expected, ForwardAddresses.ListenOn(asked, gatewayPorts) is { } addresses ? string.Join(' ', addresses.AsEnumerable()) : null);

    [Fact]
    public void AKeysRestrictionKeepsThePrincipalsRuleAboutNames()
    {
        var principal = new SshSessionPolicy { LocalForwarding = [new SshForwardRule("db.example", 80)] };
        var key = new SshSessionPolicy { LocalForwarding = [new SshForwardRule("db.example", 80) { AllowNonPublicAddresses = true }] };
        Assert.False(Assert.Single(principal.Restrict(key).LocalForwarding).AllowNonPublicAddresses);
        var all = new SshSessionPolicy { LocalForwarding = [new SshForwardRule("*", null)], AllowGatewayPorts = true };
        Assert.True(Assert.Single(all.Restrict(key).LocalForwarding).AllowNonPublicAddresses);
        Assert.False(all.Restrict(key).AllowGatewayPorts);
    }
}

/// <summary>A real <c>ssh</c> forwarding through a listening server.</summary>
[Collection(nameof(ServerProcessTests))]
public sealed class ServerForwardingTests : IDisposable
{
    private const int Length = 3_000_000;

    private static readonly SshSessionPolicy All = new()
    {
        LocalForwarding = [new SshForwardRule("*", null)],
        RemoteForwarding = [new SshForwardRule("*", null)],
        LocalStreamForwarding = ["*"],
        RemoteStreamForwarding = ["*"],
    };

    private readonly SshRig _rig = new();

    public void Dispose() => _rig.Dispose();

    private static CancellationToken Patience => new CancellationTokenSource(Servers.Patience).Token;

    private Task<SshServerListener> Listen(SshSessionPolicy policy, Func<SshServerSettings, SshServerSettings>? change = null)
    {
        SshServerSettings settings = _rig.Settings(policy);
        return SshRig.ListenAsync(change?.Invoke(settings) ?? settings);
    }

    private static Socket Listening(EndPoint endPoint)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(endPoint);
        socket.Listen();
        return socket;
    }

    private static Socket Target() => Listening(new IPEndPoint(IPAddress.Loopback, 0));

    private static int PortOf(Socket socket) => ((IPEndPoint)socket.LocalEndPoint!).Port;

    private static async Task<Socket> Connect(EndPoint to)
    {
        DateTime until = DateTime.UtcNow + Servers.Patience;
        while (true)
        {
            var socket = new Socket(to.AddressFamily, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                await socket.ConnectAsync(to, Patience);
                return socket;
            }
            catch (SocketException) when (DateTime.UtcNow < until)
            {
                socket.Dispose();
                await Task.Delay(20);
            }
        }
    }

    private static Task<Socket> Connect(int port) => Connect(new IPEndPoint(IPAddress.Loopback, port));

    private static async Task<byte[]> ReadAll(Socket socket)
    {
        var all = new MemoryStream();
        var buffer = new byte[65536];
        int read;
        while ((read = await socket.ReceiveAsync(buffer, Patience)) > 0)
        {
            all.Write(buffer, 0, read);
        }

        return all.ToArray();
    }

    private static async Task SendAll(Socket socket, ReadOnlyMemory<byte> data)
    {
        while (!data.IsEmpty)
        {
            data = data[await socket.SendAsync(data, Patience)..];
        }

        socket.Shutdown(SocketShutdown.Send);
    }

    // Each side sends, ends its direction and reads the other's to the end: data and half-close both ways.
    private static async Task Carries(Socket near, Socket target)
    {
        using Socket far = await target.AcceptAsync(Patience);
        byte[] up = RandomNumberGenerator.GetBytes(Length);
        byte[] down = RandomNumberGenerator.GetBytes(Length);
        Task<byte[]> atFar = ReadAll(far);
        await SendAll(near, up);
        byte[] arrived = await atFar;
        Assert.True(up.AsSpan().SequenceEqual(arrived), "the bytes towards the target differ");
        Task<byte[]> atNear = ReadAll(near);
        await SendAll(far, down);
        byte[] returned = await atNear;
        Assert.True(down.AsSpan().SequenceEqual(returned), "the bytes from the target differ");
    }

    private int Opened(string type) => _rig.Audit.Events.OfType<SshForwardAudit>().Count(a => a.ChannelType == type && !a.Closed);

    private int Closed(string type) => _rig.Audit.Events.OfType<SshForwardAudit>().Count(a => a.ChannelType == type && a.Closed);

    [Fact]
    public async Task AForwardConnectTimeoutLongerThanATimerTakesIsNoError()
    {
        await using SshServerListener listener = await Listen(
            All, s => s with { ServerLimits = s.ServerLimits with { ForwardConnectTimeout = TimeSpan.MaxValue } });
        using Socket target = Target();
        int local = TestPorts.Free();
        int remote = TestPorts.Free();
        _rig.Start(
            listener.LocalEndPoint.Port,
            ["-N", "-L", $"{local}:127.0.0.1:{PortOf(target)}", "-R", $"{remote}:127.0.0.1:{PortOf(target)}"]);

        using (Socket near = await Connect(local))
        {
            await Carries(near, target);
        }

        using (Socket near = await Connect(remote))
        {
            await Carries(near, target);
        }
    }

    [Fact]
    public async Task LocalAndDynamicForwardsCarryTraffic()
    {
        await using SshServerListener listener = await Listen(All);
        using Socket target = Target();
        using var unix = Listening(new UnixDomainSocketEndPoint(_rig.PathOf("t.sock")));
        int local = TestPorts.Free();
        int socks = TestPorts.Free();
        int toPath = TestPorts.Free();
        _rig.Start(
            listener.LocalEndPoint.Port,
            ["-N", "-L", $"{local}:127.0.0.1:{PortOf(target)}", "-D", $"{socks}", "-L", $"{toPath}:{_rig.PathOf("t.sock")}"]);

        using (Socket near = await Connect(local))
        {
            await Carries(near, target);
        }

        using (Socket near = await Connect(toPath))
        {
            await Carries(near, unix);
        }

        using (Socket near = await Connect(socks))
        {
            // RFC 1928: no authentication, then CONNECT to the name localhost.
            await near.SendAsync(new byte[] { 5, 1, 0 }, Patience);
            var reply = new byte[10];
            await near.ReceiveAsync(reply.AsMemory(0, 2), Patience);
            byte[] connect = [5, 1, 0, 3, 9, .. Encoding.ASCII.GetBytes("localhost"), 0, 0];
            BinaryPrimitives.WriteUInt16BigEndian(connect.AsSpan(connect.Length - 2), (ushort)PortOf(target));
            await near.SendAsync(connect, Patience);
            await near.ReceiveAsync(reply, Patience);
            Assert.Equal(0, reply[1]);
            await Carries(near, target);
        }

        await SshRig.Until(() => Closed("direct-tcpip") == 2 && Closed("direct-streamlocal@openssh.com") == 1, "the audit");
        Assert.Contains(_rig.Audit.Events.OfType<SshForwardAudit>(), a => a.Address == $"127.0.0.1:{PortOf(target)}");
    }

    [Fact]
    public async Task RemoteForwardsCarryTrafficListenOnLoopbackAndEndWithTheConnection()
    {
        await using SshServerListener listener = await Listen(All);
        using Socket target = Target();
        string path = _rig.PathOf("r.sock");
        SshRig.Client client = _rig.Start(
            listener.LocalEndPoint.Port,
            ["-N", "-R", $"0.0.0.0:0:127.0.0.1:{PortOf(target)}", "-R", $"{path}:127.0.0.1:{PortOf(target)}"]);

        await SshRig.Until(() => client.Log.Contains("Allocated port") && File.Exists(path) && Opened("streamlocal-forward@openssh.com") == 1, "the listeners");
        string log = client.Log;
        int port = int.Parse(
            log[(log.IndexOf("Allocated port ", StringComparison.Ordinal) + 15)..].Split(' ')[0], System.Globalization.CultureInfo.InvariantCulture);

        // 0.0.0.0 was asked for; without the grant of gateway ports only loopback is listened on.
        IPEndPoint[] listening = [.. IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Where(e => e.Port == port)];
        Assert.NotEmpty(listening);
        Assert.All(listening, e => Assert.True(IPAddress.IsLoopback(e.Address), e.ToString()));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }

        using (Socket near = await Connect(port))
        {
            await Carries(near, target);
        }

        using (Socket near = await Connect(new UnixDomainSocketEndPoint(path)))
        {
            await Carries(near, target);
        }

        await SshRig.Until(() => Closed("forwarded-tcpip") == 1 && Closed("forwarded-streamlocal@openssh.com") == 1, "the audit");
        Assert.Contains(_rig.Audit.Events.OfType<SshForwardAudit>(), a => a.Originator?.StartsWith("127.0.0.1:", StringComparison.Ordinal) == true);

        client.Process.Kill();
        await SshRig.Until(() => Closed("tcpip-forward") == 1 && Closed("streamlocal-forward@openssh.com") == 1, "the listeners to close");
        Assert.False(File.Exists(path));
        using var late = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await Assert.ThrowsAsync<SocketException>(async () => await late.ConnectAsync(IPAddress.Loopback, port, Patience));
    }

    [Fact]
    public async Task AForwardCanBeCancelled()
    {
        await using SshServerListener listener = await Listen(All);
        int port = listener.LocalEndPoint.Port;
        string control = _rig.PathOf("ctl");
        string path = _rig.PathOf("c.sock");
        int remote = TestPorts.Free();
        _rig.Start(port, ["-N", "-M", "-S", control]);
        await SshRig.Until(() => File.Exists(control), "the master");
        string[] forwards = ["-R", $"{remote}:127.0.0.1:9", "-R", $"{path}:127.0.0.1:9"];
        Assert.Equal(0, (await _rig.RunAsync(port, ["-S", control, "-O", "forward", .. forwards])).Code);
        await SshRig.Until(() => Opened("tcpip-forward") == 1 && File.Exists(path), "the listeners");
        Assert.Equal(0, (await _rig.RunAsync(port, ["-S", control, "-O", "cancel", .. forwards])).Code);
        await SshRig.Until(() => Closed("tcpip-forward") == 1 && !File.Exists(path), "the listeners to close");
    }

    [Fact]
    public async Task WithoutAGrantNothingIsForwarded()
    {
        await using SshServerListener listener = await Listen(new SshSessionPolicy { AllowExec = true });
        using Socket target = Target();
        string existing = _rig.PathOf("t.sock");
        using var unix = Listening(new UnixDomainSocketEndPoint(existing));
        string asked = _rig.PathOf("r.sock");
        int local = TestPorts.Free();
        int remote = TestPorts.Free();
        int toPath = TestPorts.Free();
        SshRig.Client client = _rig.Start(
            listener.LocalEndPoint.Port,
            ["-N", "-L", $"{toPath}:{existing}", "-L", $"{local}:127.0.0.1:{PortOf(target)}", "-R", $"{remote}:127.0.0.1:{PortOf(target)}", "-R", $"{asked}:127.0.0.1:9"]);
        await SshRig.Until(() => client.Log.Split("forwarding failed").Length == 3, "the refusals");
        using (Socket near = await Connect(local))
        {
            Assert.Empty(await ReadAll(near));
        }

        using (Socket near = await Connect(toPath))
        {
            Assert.Empty(await ReadAll(near));
        }

        Assert.False(unix.Poll(0, SelectMode.SelectRead), "something connected to the socket");
        SshRig.Ran path = await _rig.RunAsync(listener.LocalEndPoint.Port, ["-W", "localhost:1"]);
        Assert.NotEqual(0, path.Code);
        Assert.Contains("administratively prohibited", path.Log);
        Assert.Contains("administratively prohibited", client.Log);
        Assert.False(File.Exists(asked));
        Assert.False(target.Poll(0, SelectMode.SelectRead), "something connected to the target");
        Assert.Empty(_rig.Audit.Events.OfType<SshForwardAudit>());
        Assert.Contains(_rig.Audit.Events.OfType<SshRefusalAudit>(), r => r.Subject == "direct-tcpip" || r.Subject == "channel direct-tcpip");
    }

    [Theory]
    [InlineData("loopback.test", false, false, false)]
    [InlineData("loopback.test", true, false, true)]
    [InlineData("loopback.test", false, true, true)]
    [InlineData("unknown.test", true, false, false)]
    public async Task ANameReachesLoopbackOnlyWhenTrustedOrTheAddressIsGranted(string name, bool trusted, bool address, bool reached)
    {
        using Socket target = Target();
        var policy = new SshSessionPolicy
        {
            LocalForwarding =
            [
                new SshForwardRule(name, PortOf(target)) { AllowNonPublicAddresses = trusted },
                .. address ? [new SshForwardRule("127.0.0.1", PortOf(target))] : Array.Empty<SshForwardRule>(),
            ],
        };
        var state = new SshServerState(_rig.Settings(policy))
        {
            Resolve = (asked, _) => asked == "loopback.test"
                ? Task.FromResult<IPAddress[]>([IPAddress.Loopback])
                : Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound)),
        };
        await using SshServerListener listener = SshServerListener.Start(new IPEndPoint(IPAddress.Loopback, 0), state);
        SshRig.Client client = _rig.Start(listener.LocalEndPoint.Port, ["-W", $"{name}:{PortOf(target)}"]);
        if (reached)
        {
            using Socket far = await target.AcceptAsync(Patience);
            await SendAll(far, "hello"u8.ToArray());
            client.Process.StandardInput.Close();
            Assert.Equal("hello", (await client.ExitAsync()).Output);
        }
        else
        {
            // A refused address and a name that does not exist read alike.
            SshRig.Ran ran = await client.ExitAsync();
            Assert.Contains("open failed: connect failed: connect failed", ran.Log + ran.Error);
            Assert.False(target.Poll(0, SelectMode.SelectRead));
            Assert.Single(_rig.Audit.Events.OfType<SshRefusalAudit>(), r => r.Subject == "channel direct-tcpip");
        }
    }

    [Fact]
    public async Task ALostConnectionResetsWhatItForwarded()
    {
        await using SshServerListener listener = await Listen(All);
        using Socket target = Target();
        SshRig.Client client = _rig.Start(listener.LocalEndPoint.Port, ["-W", $"127.0.0.1:{PortOf(target)}"]);
        using Socket far = await target.AcceptAsync(Patience);
        await client.Process.StandardInput.BaseStream.WriteAsync("part"u8.ToArray());
        await client.Process.StandardInput.BaseStream.FlushAsync();
        var buffer = new byte[4];
        Assert.Equal(4, await far.ReceiveAsync(buffer, Patience));
        client.Process.Kill();

        // Not an orderly end: the target must not take what it got for all there was.
        await RecursiveAI.OneSsh.Tests.SocketAbortTests.AssertCutAsync(far);
        await SshRig.Until(() => Closed("direct-tcpip") == 1, "the audit");
    }

    [Fact]
    public async Task ListenersAreCappedAndNoFileIsReplaced()
    {
        await using SshServerListener listener = await Listen(
            All, s => s with { ServerLimits = new SshServerLimits { MaxListenersPerConnection = 3, MaxListenersPerPrincipal = 2 } });
        string file = _rig.PathOf("kept");
        File.WriteAllText(file, "precious");
        SshRig.Client client = _rig.Start(
            listener.LocalEndPoint.Port,
            ["-N", "-R", $"{file}:127.0.0.1:9", "-R", "0:127.0.0.1:9", "-R", "0:127.0.0.1:10", "-R", "0:127.0.0.1:11"]);
        await SshRig.Until(() => _rig.Audit.Events.OfType<SshRefusalAudit>().Count() == 2, "the refusals");
        Assert.Equal("precious", File.ReadAllText(file));
        Assert.Equal(2, Opened("tcpip-forward"));
        Assert.True(_rig.Audit.Refused("the principal has too many listeners"));
        Assert.False(client.Process.HasExited);
    }

    [Fact]
    public async Task ConnectionsStillDrainingCountAgainstTheChannelLimit()
    {
        await using SshServerListener listener = await Listen(All, s => s with { Limits = new SshLimits { MaxChannels = 4 } });
        using Socket target = Target();
        await using var client = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        var held = new List<Socket>();
        var chunk = new byte[65536];
        SshChannelOpenException? refused = null;
        for (int i = 0; i < 8 && refused is null; i++)
        {
            try
            {
                await using Stream tunnel = await client.OpenTcpAsync("127.0.0.1", PortOf(target), Patience);
                held.Add(await target.AcceptAsync(Patience));

                // The target reads nothing: send until no more is taken, then leave.
                using var full = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                try
                {
                    while (true)
                    {
                        await tunnel.WriteAsync(chunk, full.Token);
                    }
                }
                catch (OperationCanceledException)
                {
                }
            }
            catch (SshChannelOpenException e)
            {
                refused = e;
            }
        }

        Assert.Equal(SshChannelOpenFailureReason.ResourceShortage, refused?.Reason);
        Assert.Equal(4, held.Count);
        held.ForEach(s => s.Dispose());
    }

    [Fact]
    public async Task AtTheLimitAForwardCanBeReplacedAtOnce()
    {
        await using SshServerListener listener = await Listen(All, s => s with { Limits = new SshLimits { MaxChannels = 4 } });
        using Socket target = Target();
        await using var client = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        var held = new List<(Stream Tunnel, Socket Far)>();

        async Task<(Stream, Socket)> Open()
        {
            Stream tunnel = await client.OpenTcpAsync("127.0.0.1", PortOf(target), Patience);
            return (tunnel, await target.AcceptAsync(Patience));
        }

        for (int i = 0; i < 3; i++)
        {
            held.Add(await Open());
        }

        var reading = new List<Task>();
        for (int i = 0; i < 500; i++)
        {
            (Stream tunnel, Socket far) = await Open();
            await tunnel.WriteAsync("ping"u8.ToArray(), Patience);
            await tunnel.DisposeAsync();
            reading.Add(Task.Run(async () =>
            {
                using (far)
                {
                    Assert.Equal("ping"u8.ToArray(), await ReadAll(far));
                }
            }));
        }

        await Task.WhenAll(reading);
        foreach ((Stream tunnel, Socket far) in held)
        {
            await tunnel.DisposeAsync();
            far.Dispose();
        }
    }

    [Fact]
    public async Task ManyForwardedConnectionsLeaveNoDescriptorBehind()
    {
        await using SshServerListener listener = await Listen(All);
        using Socket target = Target();
        int local = TestPorts.Free();
        _rig.Start(listener.LocalEndPoint.Port, ["-N", "-L", $"{local}:127.0.0.1:{PortOf(target)}"]);

        async Task Once()
        {
            using Socket near = await Connect(local);
            using Socket far = await target.AcceptAsync(Patience);
            await SendAll(near, "ping"u8.ToArray());
            Assert.Equal("ping"u8.ToArray(), await ReadAll(far));
            await SendAll(far, "pong"u8.ToArray());
            Assert.Equal("pong"u8.ToArray(), await ReadAll(near));
        }

        static int Descriptors() => Directory.GetFileSystemEntries("/proc/self/fd").Length;
        await Once();
        int before = Descriptors();

        // More than a connection has channels, so each must have been let go.
        for (int i = 0; i < 150; i++)
        {
            await Once();
        }

        await SshRig.Until(() => Closed("direct-tcpip") == 151 && Descriptors() <= before + 10, "the descriptors to be released");
    }
}

public class PolicyNarrowingTests
{
    [Theory]
    [InlineData("*.example.com", "::1%.example.com", false)]
    [InlineData("*.example.com", "fd00::1%x.example.com", false)]
    [InlineData("*.example.com", "2606:4700::1111%.example.com", false)]
    [InlineData("*.example.com", "a%.example.com", false)]
    [InlineData("*.example.com", "::1\uff05.example.com", false)]
    [InlineData("*1", "::1", false)]
    [InlineData("*1", "[::1]", false)]
    [InlineData("*f*", "::ffff:127.0.0.1", false)]
    [InlineData("*x*", "0x7f000001", false)]
    [InlineData("0177.*", "0177.0.0.01", false)]
    [InlineData("127.1", "127.0.0.1", false)]
    [InlineData("*.1", "127.0.0.1.", false)]
    [InlineData("a*", "abcd::1", false)]
    [InlineData("127.0.0.1", "127.1", true)]
    [InlineData("127.0.0.1", "::ffff:127.0.0.1", true)]
    [InlineData("127.0.0.*", "0x7f000001", true)]
    [InlineData("::1", "0:0::1", true)]
    [InlineData("::1", "[::1]", true)]
    [InlineData("::1", "::1%.example.com", true)]
    [InlineData("fd00::*", "fd00:0::5", true)]
    [InlineData("*", "::1%.example.com", true)]
    [InlineData("*.example.com", "db.Example.COM", true)]
    [InlineData("*.example.com.", "db.example.com.", true)]
    [InlineData("b\u00fccher.example", "b\u00fccher.example", true)]
    [InlineData("web?", "web1", true)]
    [InlineData("s.example", "\u017f.example", false)]
    public void ARuleGrantsWhatWillBeConnectedTo(string rule, string host, bool allowed) =>
        Assert.Equal(allowed, PolicyRules.AllowsHost([new SshForwardRule(rule, null)], host, 22));

    [Theory]
    [InlineData("*.example.com", "::1%.example.com")]
    [InlineData("*1", "::1")]
    [InlineData("::*", "*1")]
    public void ARestrictionDoesNotTurnANameRuleIntoAnAddress(string principal, string key)
    {
        var policy = new SshSessionPolicy { LocalForwarding = [new SshForwardRule(principal, 22)] };
        var other = new SshSessionPolicy { LocalForwarding = [new SshForwardRule(key, 22)] };
        Assert.Empty(policy.Restrict(other).LocalForwarding);
    }

    [Theory]
    [InlineData("/x/*/app.sock", "/x/./app.sock")]
    [InlineData("/x/*/app.sock", "/x//app.sock")]
    [InlineData("/var/run/*/*", "/var/run/./docker.sock")]
    [InlineData("/x/*", "/x/")]
    [InlineData("*", "/x/./a")]
    [InlineData("*", "//x")]
    public void ADotOrEmptySegmentIsNeverGranted(string pattern, string path) =>
        Assert.False(PolicyRules.AllowsPath([pattern], path));

    [Theory]
    [InlineData("10.0.0.*", "10.0.0.evil.example", "10.0.0.evil.example")]
    [InlineData("10.0.0.*", "10.0.0.*a", "10.0.0.xa")]
    [InlineData("10.0.0.*a", "10.0.0.*", "10.0.0.xa")]
    public void ARestrictionDoesNotTurnAnAddressRuleIntoAName(string principal, string key, string host)
    {
        var policy = new SshSessionPolicy { LocalForwarding = [new SshForwardRule(principal, 22)] };
        var other = new SshSessionPolicy { LocalForwarding = [new SshForwardRule(key, 22)] };
        SshSessionPolicy narrowed = policy.Restrict(other);
        Assert.False(PolicyRules.AllowsHost(narrowed.LocalForwarding, host, 22));
    }

    [Theory]
    [InlineData("/run/*.sock", "/run/private/agent.sock", "/run/private/agent.sock", false)]
    [InlineData("/run/*", "/run/a/*", "/run/a/b", false)]
    [InlineData("**", "*", "/etc/x", false)]
    [InlineData("/run/*.sock", "/run/a.sock", "/run/a.sock", true)]
    [InlineData("*", "/run/private/agent.sock", "/run/private/agent.sock", true)]
    [InlineData("/run/*/x", "/run/a/*", "/run/a/x", false)]
    public void ARestrictionKeepsAPathPatternWithinItsSegments(string principal, string key, string path, bool allowed)
    {
        var policy = new SshSessionPolicy { LocalStreamForwarding = [principal], RemoteStreamForwarding = [principal] };
        var other = new SshSessionPolicy { LocalStreamForwarding = [key], RemoteStreamForwarding = [key] };
        SshSessionPolicy narrowed = policy.Restrict(other);
        Assert.Equal(allowed, PolicyRules.AllowsPath(narrowed.LocalStreamForwarding, path));
        Assert.Equal(allowed, PolicyRules.AllowsPath(narrowed.RemoteStreamForwarding, path));
    }
}
