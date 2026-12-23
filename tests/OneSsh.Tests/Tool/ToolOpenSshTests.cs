using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace RecursiveAI.OneSsh.Tests.Tool;

/// <summary>The tool against OpenSSH's server: a command, a jump, each forwarding and copies. The remote commands run in the
/// account's shell without a terminal and write only into the fixture's scratch directory.</summary>
public class ToolOpenSshTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task CommandsJumpsForwardingsAndCopies()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using ToolRig rig = await ToolRig.StartAsync();
        string port = sshd.Port.ToString(CultureInfo.InvariantCulture);
        string[] common =
        [
            "-Fnone", "-i" + sshd.UserKey, "-oUserKnownHostsFile=" + sshd.KnownHosts, "-oGlobalKnownHostsFile=none",
        ];
        string host = Environment.UserName + "@127.0.0.1";

        var command = await rig.RunAsync([.. common, "-p", port, host, "echo", "out;", "exit", "9"]);
        Assert.Equal((9, "out\n"), (command.Status, command.Output));

        // A jump host takes its settings from the configuration, never from the destination's options.
        rig.Secret("config", $"Host jump through\n HostName 127.0.0.1\n Port {port}\n IdentityFile {sshd.UserKey}\n"
            + $" UserKnownHostsFile {sshd.KnownHosts}\n");
        var jumped = await rig.RunAsync(["-F", rig.PathOf("config"), "-J", "jump", "through", "echo", "jumped"]);
        Assert.Equal((0, "jumped\n"), (jumped.Status, jumped.Output));

        Directory.CreateDirectory(rig.PathOf("there"));
        Directory.CreateDirectory(rig.PathOf("back"));
        File.WriteAllText(rig.PathOf("one"), "1");
        File.WriteAllText(rig.PathOf("two"), "2");
        string remote = $"{host}:{rig.PathOf("there")}";
        var up = await rig.RunAsync(["scp", .. common, "-P", port, "one", "two", remote]);
        Assert.True(up.Status == 0, up.Error);
        var down = await rig.RunAsync(["scp", .. common, "-P", port, "-r", remote, "back"]);
        Assert.True(down.Status == 0, down.Error);
        Assert.Equal("2", File.ReadAllText(rig.PathOf("back/there/two")));

        // Several files need a directory to go into: the second would otherwise replace the first.
        Assert.Equal(1, (await rig.RunAsync(["scp", .. common, "-P", port, "one", "two", remote + "/none"])).Status);
        Assert.False(File.Exists(rig.PathOf("there/none")));

        int local = FreePort();
        int dynamic = FreePort();
        int reverse = FreePort();
        using var forwarding = rig.Start(
            [.. common, "-p", port, "-N", $"-L{local}:127.0.0.1:{port}", $"-D{dynamic}", $"-R{reverse}:127.0.0.1:{port}", host]);
        try
        {
            Assert.StartsWith("SSH-2.0-", await BannerAsync(local), StringComparison.Ordinal);
            Assert.StartsWith("SSH-2.0-", await BannerAsync(reverse), StringComparison.Ordinal);

            // SOCKS5 without authentication, to 127.0.0.1 and the server's port (RFC 1928).
            byte[] connect = [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, (byte)(sshd.Port >> 8), (byte)sshd.Port];
            Assert.Contains("SSH-2.0-", await BannerAsync(dynamic, connect), StringComparison.Ordinal);
        }
        finally
        {
            forwarding.Kill(entireProcessTree: true);
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    // Waits for the port to listen, then reads until an SSH banner has arrived.
    private static async Task<string> BannerAsync(int port, byte[]? first = null)
    {
        using var limit = new CancellationTokenSource(Patience);
        while (true)
        {
            using var client = new TcpClient();
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port, limit.Token);
            }
            catch (SocketException)
            {
                await Task.Delay(50, limit.Token);
                continue;
            }

            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(first ?? [], limit.Token);
            byte[] buffer = new byte[256];
            var seen = new StringBuilder();
            int read;
            while ((read = await stream.ReadAsync(buffer, limit.Token)) > 0)
            {
                seen.Append(Encoding.Latin1.GetString(buffer, 0, read));
                if (seen.ToString().Contains("SSH-2.0-", StringComparison.Ordinal))
                {
                    break;
                }
            }

            return seen.ToString();
        }
    }
}
