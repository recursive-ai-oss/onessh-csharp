using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using OneSsh.Tests.Server;
using System.Threading;
using RecursiveAI.OneSsh.X11;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>An X server that speaks connection setup only: it records what each client presented, answers "ok" and echoes.</summary>
internal sealed class XStandIn : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly List<Socket> _accepted = [];

    public XStandIn(string directory)
    {
        _listener.Start(64);

        // An ephemeral port is above 6000, so it is a display number.
        Number = ((IPEndPoint)_listener.LocalEndpoint).Port - XDisplay.BasePort;
        AuthorityFile = Path.Combine(directory, "real-authority");
        File.WriteAllBytes(AuthorityFile, XAuthority.Create(Dns.GetHostName(), Number, XAuthority.CookieProtocol, Cookie));
        _ = AcceptAsync();
    }

    public byte[] Cookie { get; } = RandomNumberGenerator.GetBytes(16);

    public int Number { get; }

    public string Display => $"127.0.0.1:{Number}";

    public string AuthorityFile { get; }

    public List<XSetup> Setups { get; } = [];

    public int Connections
    {
        get
        {
            lock (_accepted)
            {
                return _accepted.Count;
            }
        }
    }

    public void Dispose()
    {
        _listener.Stop();
        lock (_accepted)
        {
            _accepted.ForEach(s => s.Dispose());
        }
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                Socket socket = await _listener.AcceptSocketAsync();
                lock (_accepted)
                {
                    _accepted.Add(socket);
                }

                _ = ServeAsync(socket);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
        }
    }

    private async Task ServeAsync(Socket socket)
    {
        try
        {
            var stream = new NetworkStream(socket, ownsSocket: true);
            byte[] buffer = new byte[4096];
            int filled = 0;
            int used = 0;
            XSetup? setup = null;
            while (used == 0)
            {
                int count = await stream.ReadAsync(buffer.AsMemory(filled));
                if (count == 0)
                {
                    return;
                }

                filled += count;
                used = XSetup.TryRead(buffer.AsSpan(0, filled), out setup);
            }

            lock (Setups)
            {
                Setups.Add(setup!);
            }

            await stream.WriteAsync("ok"u8.ToArray());
            await stream.WriteAsync(buffer.AsMemory(used, filled - used));
            await stream.CopyToAsync(stream);
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
        {
        }
    }
}

/// <summary>A real X server, on a display of its own that demands its cookie.</summary>
internal sealed class Xvfb : IDisposable
{
    private const string Server = "/usr/bin/Xvfb";
    public const string Client = "/usr/bin/xdpyinfo";

    private readonly Process _process;

    private Xvfb(Process process, string display, string authorityFile)
    {
        _process = process;
        Display = display;
        AuthorityFile = authorityFile;
    }

    public string Display { get; }

    public string AuthorityFile { get; }

    public static async Task<Xvfb> StartAsync(string directory)
    {
        if (!File.Exists(Server) || !File.Exists(Client) || !File.Exists("/usr/bin/xauth"))
        {
            Assert.Skip("Xvfb, xdpyinfo and xauth are needed.");
        }

        byte[] cookie = RandomNumberGenerator.GetBytes(16);
        string serverAuthority = Path.Combine(directory, "xvfb-authority");
        File.WriteAllBytes(serverAuthority, XAuthority.Create(Dns.GetHostName(), 0, XAuthority.CookieProtocol, cookie));
        // Without -noreset the server forgets the cookies it generated, those of ssh -X too, when its last client leaves.
        Process process = Process.Start(new ProcessStartInfo(
            Server, ["-displayfd", "1", "-screen", "0", "64x64x24", "-nolisten", "tcp", "-noreset", "-auth", serverAuthority])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        _ = process.StandardError.ReadToEndAsync();
        using var deadline = new CancellationTokenSource(Servers.Patience);
        int number = int.Parse((await process.StandardOutput.ReadLineAsync(deadline.Token))!);
        string authority = Path.Combine(directory, "display-authority");
        File.WriteAllBytes(authority, XAuthority.Create(Dns.GetHostName(), number, XAuthority.CookieProtocol, cookie));
        return new Xvfb(process, $":{number}", authority);
    }

    public void Dispose()
    {
        _process.Kill();
        _process.WaitForExit();
        _process.Dispose();
    }
}
