using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

public class EventOrderTests
{
    [Fact]
    public void AChannelCloseAndADisconnectInOneReadAreBothReportedInOrder()
    {
        TestHostKey host = TestHostKey.Ed25519Key();
        using var client = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = "test",
            Algorithms = SshAlgorithms.Default(SshRole.Client),
            Credentials = [SshCredential.Password("test password")],
        });
        using var server = SshEngine.CreateServer(new SshServerEngineOptions
        {
            HostKeys = [host.Public],
            AuthenticationMethods = ["password"],
            Algorithms = SshAlgorithms.Default(SshRole.Server),
        });
        var seen = new List<SshEvent>();
        client.Start(TimeSpan.Zero);
        server.Start(TimeSpan.Zero);

        void Answer(SshEngine engine)
        {
            while (engine.TryReadEvent(out SshEvent? sshEvent))
            {
                if (engine == server)
                {
                    seen.Add(sshEvent);
                }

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
                        engine.AcceptChannel(open.Channel);
                        break;
                }

                engine.Receive([], TimeSpan.Zero);
            }
        }

        void Pump()
        {
            for (int i = 0; i < 100; i++)
            {
                byte[] up = client.Output.ToArray();
                client.ConsumeOutput(up.Length);
                byte[] down = server.Output.ToArray();
                server.ConsumeOutput(down.Length);
                server.Receive(up, TimeSpan.Zero);
                client.Receive(down, TimeSpan.Zero);
                Answer(client);
                Answer(server);
            }
        }

        Pump();
        Assert.Equal(SshEnginePhase.Connection, client.Phase);
        uint channel = client.OpenChannel(new SessionOpenData());
        Pump();

        // The server closes its side; the client answers and leaves at once.
        uint served = seen.OfType<ChannelOpenRequested>().Single().Channel;
        server.CloseChannel(served);
        client.Receive(server.Output.Span, TimeSpan.Zero);
        server.ConsumeOutput(server.Output.Length);
        client.CloseChannel(channel);
        client.Disconnect();
        seen.Clear();
        server.Receive(client.Output.Span, TimeSpan.Zero);
        while (server.TryReadEvent(out SshEvent? sshEvent))
        {
            seen.Add(sshEvent);
        }

        Assert.Collection(seen,
            first => Assert.IsType<ChannelClosed>(first),
            second => Assert.IsType<ConnectionClosed>(second));
    }
}
