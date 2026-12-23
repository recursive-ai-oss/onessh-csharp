using System.Net;
using System.Net.Sockets;
using System.Threading;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace OneSsh.Tests;

/// <summary>A peer that floods a server over TCP and never reads, with the real driver in between.</summary>
public sealed class FloodOverSocketTests
{
    private sealed class Ignore : ISshEventHandler
    {
        public ValueTask HandleAsync(SshEvent sshEvent, SshDriver driver, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task APeerThatNeverReadsMakesAServerHoldLittleBeforeAuthentication()
    {
        CancellationToken cancel = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var attacker = new TcpClient { ReceiveBufferSize = 4096 };
        await attacker.ConnectAsync((IPEndPoint)listener.LocalEndpoint, cancel);
        using TcpClient accepted = await listener.AcceptTcpClientAsync(cancel);
        accepted.SendBufferSize = 4096;

        using var engine = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [TestHostKey.Ed25519Key().Public],
            AuthenticationMethods = ["none"],
            Algorithms = SshAlgorithms.Default(SshRole.Server),
        });
        var driver = new SshDriver(engine, accepted.GetStream(), new Ignore(), TimeProvider.System, SshLimits.Default);
        Task run = driver.RunAsync(cancel);

        NetworkStream stream = attacker.GetStream();
        await stream.WriteAsync(Wire.Line("SSH-2.0-script"), cancel);
        await stream.WriteAsync(Wire.Plain(Wire.KexInit(["curve25519-sha256"])), cancel);

        byte[] one = Wire.Plain(new byte[] { 8 });
        byte[] flood = new byte[one.Length * 4096];
        for (int i = 0; i < 4096; i++)
        {
            one.CopyTo(flood, i * one.Length);
        }

        long sent = 0, peak = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        stop.CancelAfter(TimeSpan.FromSeconds(10));
        Task sender = Task.Run(async () =>
        {
            try
            {
                while (sent < 64L << 20)
                {
                    await stream.WriteAsync(flood, stop.Token);
                    sent += flood.Length;
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                // The server closed, or stopped reading.
            }
        }, cancel);

        while (!sender.IsCompleted)
        {
            lock (driver.Gate)
            {
                if (!run.IsCompleted)
                {
                    peak = Math.Max(peak, engine.Output.Length);
                }
            }

            await Task.Delay(1, cancel);
        }

        attacker.Close();
        await driver.DisposeAsync();
        TestContext.Current.TestOutputHelper!.WriteLine($"peak queued output {peak}, attacker bytes accepted {sent}");
        Assert.InRange(peak, 0, 512 * 1024);
    }
}
