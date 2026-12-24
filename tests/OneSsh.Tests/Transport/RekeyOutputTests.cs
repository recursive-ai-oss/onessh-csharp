using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

public class RekeyOutputTests
{
    private const int MaxBuffered = 64 * 1024;

    // Data held back by a key exchange leaves as one packet per message, which for tiny messages is many times their size.
    [Fact]
    public void DataHeldDuringAKeyExchangeStaysWithinTheOutputBoundOnTheWire()
    {
        TestHostKey host = TestHostKey.Ed25519Key();
        using var client = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = "test",
            Algorithms = SshAlgorithms.Default(SshRole.Client),
            Credentials = [SshCredential.Password("test password")],
            Limits = SshLimits.Default with { ChannelMaxPacketSize = 1 },
        });
        using var server = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [host.Public],
            AuthenticationMethods = ["password"],
            Algorithms = SshAlgorithms.Default(SshRole.Server),
            Limits = SshLimits.Default with { MaxBufferedBytes = MaxBuffered },
        });
        uint? served = null;
        int received = 0;
        bool closed = false;
        client.Start(TimeSpan.Zero);
        server.Start(TimeSpan.Zero);

        void Answer(SshEngine engine)
        {
            while (engine.TryReadEvent(out SshEvent? sshEvent))
            {
                switch (sshEvent)
                {
                    case HostKeyVerificationRequired:
                        engine.AcceptHostKey();
                        break;
                    case SignatureRequired sign:
                        engine.ProvideSignature(host.Sign(sign.Data.Span, sign.Algorithm));
                        break;
                    case PasswordRequired:
                        engine.ProvidePassword("test password"u8);
                        break;
                    case AuthenticationRequested { Attempt: SshPasswordAttempt }:
                        engine.AcceptAuthentication(new SshSessionPolicy { AllowExec = true });
                        break;
                    case AuthenticationRequested:
                        engine.RejectAuthentication();
                        break;
                    case ChannelOpenRequested open:
                        served = open.Channel;
                        engine.AcceptChannel(open.Channel);
                        break;
                    case ChannelDataReceived data:
                        received += data.Data.Length;
                        break;
                    case ConnectionClosed:
                        closed = true;
                        break;
                }

                engine.Receive([], TimeSpan.Zero);
            }
        }

        int largestOutput = 0;
        void Pump()
        {
            for (int i = 0; i < 100; i++)
            {
                byte[] up = client.Output.ToArray();
                client.ConsumeOutput(up.Length);
                byte[] down = server.Output.ToArray();
                largestOutput = Math.Max(largestOutput, down.Length);
                server.ConsumeOutput(down.Length);
                server.Receive(up, TimeSpan.Zero);
                client.Receive(down, TimeSpan.Zero);
                Answer(client);
                Answer(server);
            }
        }

        Pump();
        client.OpenChannel(new SessionOpenData());
        Pump();
        largestOutput = 0;

        server.RequestKeyExchange();
        byte[] toSend = new byte[MaxBuffered];
        int sent = server.SendData(served!.Value, toSend);
        Assert.InRange(sent, 1, toSend.Length - 1);
        Pump();

        // The key exchange's own messages come on top of what was held.
        Assert.InRange(largestOutput, sent, MaxBuffered + 4096);
        Assert.False(closed);
        Assert.Equal(sent, received);
        Assert.True(server.SendData(served.Value, toSend) > 0);
    }
}
