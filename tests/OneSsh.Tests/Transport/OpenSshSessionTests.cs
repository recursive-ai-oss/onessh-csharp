using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>The whole engine against a local OpenSSH, both ways: real public key and password authentication, a command, its
/// output and exit status, with a rekey forced by the peer's RekeyLimit while data flows. Skipped unless ONESSH_OPENSSH names
/// an OpenSSH installation. Servers listen on loopback only.</summary>
public class OpenSshSessionTests
{
    private const int Length = 300_000;

    private static readonly string? OpenSsh = Environment.GetEnvironmentVariable("ONESSH_OPENSSH");

    private static string Tool(string relative) => Path.Combine(OpenSsh!, relative);

    private static Process Start(string file, IEnumerable<string> arguments, params (string Name, string Value)[] environment)
    {
        var start = new ProcessStartInfo(file)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("DISPLAY");
        foreach ((string name, string value) in environment)
        {
            start.Environment[name] = value;
        }

        return Process.Start(start)!;
    }

    private static void KeyGen(params string[] arguments)
    {
        using Process process = Start(Tool("bin/ssh-keygen"), ["-q", .. arguments]);
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    private static void Require()
    {
        if (OpenSsh is null)
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }
    }

    // The socket pump: moves bytes and time, and hands every event to the handler, until it says it is done.
    private static void Pump(SshEngine engine, Socket socket, Func<SshEvent, bool> handle, Func<bool>? mayDisconnect = null)
    {
        byte[] buffer = new byte[65536];
        var clock = Stopwatch.StartNew();
        bool done = false;
        while (true)
        {
            while (engine.TryReadEvent(out SshEvent? sshEvent))
            {
                if (sshEvent is ConnectionClosed closed)
                {
                    // A peer may leave without closing its channel: ssh's CHANNEL_CLOSE waits behind a rekey of its own,
                    // its DISCONNECT does not.
                    if (!done && !(closed.Error is SshDisconnectedException { ByPeer: true } && mayDisconnect?.Invoke() == true))
                    {
                        throw new InvalidOperationException("The connection closed: " + closed.Error.Message);
                    }
                }
                else
                {
                    done |= handle(sshEvent);
                }

                // An answered question leaves input waiting.
                if (!engine.IsInputPaused)
                {
                    engine.Receive([], clock.Elapsed);
                }
            }

            while (!engine.Output.IsEmpty)
            {
                int sent = socket.Send(engine.Output.Span);
                engine.ConsumeOutput(sent);
            }

            if (done || engine.Phase == SshEnginePhase.Closed)
            {
                break;
            }

            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(30), "timed out");
            if (!engine.IsInputPaused && socket.Poll(TimeSpan.FromMilliseconds(20), SelectMode.SelectRead))
            {
                int read = socket.Receive(buffer);
                if (read == 0)
                {
                    engine.ReceiveEndOfStream(clock.Elapsed);
                }
                else
                {
                    engine.Receive(buffer.AsSpan(0, read), clock.Elapsed);
                }
            }

            engine.Advance(clock.Elapsed);
        }
    }

    [Theory]
    [InlineData("ed25519", false)]
    [InlineData("ecdsa", false)]
    [InlineData("rsa", false)]
    [InlineData("ed25519", true)]
    public Task APublicKeyAndACommandAgainstSshd(string type, bool certificate) => Task.Run(() => ClientAgainstSshd(type, certificate));

    private static void ClientAgainstSshd(string type, bool certificate)
    {
        Require();
        string directory = Directory.CreateTempSubdirectory("onessh-session-").FullName;
        Process? sshd = null;
        try
        {
            string hostKey = Path.Combine(directory, "host_key");
            string userKey = Path.Combine(directory, "user_key");
            KeyGen("-t", "ed25519", "-N", "", "-f", hostKey);
            KeyGen("-t", type, "-N", "", "-f", userKey);
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();

            SshCertificate? userCertificate = null;
            string trust = $"AuthorizedKeysFile {userKey}.pub";
            if (certificate)
            {
                string authority = Path.Combine(directory, "ca");
                KeyGen("-t", "ed25519", "-N", "", "-f", authority);
                KeyGen("-s", authority, "-I", "user", "-n", Environment.UserName, userKey + ".pub");
                userCertificate = SshCertificate.ParseLine(File.ReadAllText(userKey + "-cert.pub"));
                trust = $"AuthorizedKeysFile none\nTrustedUserCAKeys {authority}.pub";
            }

            string config = Path.Combine(directory, "sshd_config");
            File.WriteAllText(config,
                $"Port {port}\nListenAddress 127.0.0.1\nHostKey {hostKey}\n{trust}\nPidFile {directory}/sshd.pid\n"
                + "StrictModes no\nUsePAM no\nPasswordAuthentication no\nRekeyLimit 64K\nLogLevel DEBUG3\n");
            sshd = Start(Tool("sbin/sshd"), ["-f", config, "-D", "-d", "-e"]);
            var log = new StringBuilder();
            var listening = new TaskCompletionSource();
            sshd.ErrorDataReceived += (_, e) =>
            {
                lock (log)
                {
                    log.AppendLine(e.Data);
                }

                if (e.Data?.Contains("Server listening", StringComparison.Ordinal) != false)
                {
                    listening.TrySetResult();
                }
            };
            sshd.BeginErrorReadLine();
            Assert.True(listening.Task.Wait(TimeSpan.FromSeconds(10)), "sshd did not start");

            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            socket.Connect(IPAddress.Loopback, port);
            var key = SshCredential.Key(SshKeyFile.Read(File.ReadAllBytes(userKey)), userCertificate);
            using var engine = SshEngine.CreateClient(new SshClientEngineOptions
            {
                UserName = Environment.UserName,
                Algorithms = SshAlgorithms.Default(SshRole.Client),
                Credentials = [key],
            });
            engine.Start(TimeSpan.Zero);
            var output = new MemoryStream();
            uint channel = 0;
            uint? status = null;
            int exchanges = 0;
            try
            {
                Pump(engine, socket, sshEvent =>
                {
                    switch (sshEvent)
                    {
                        case HostKeyVerificationRequired:
                            engine.AcceptHostKey();
                            break;
                        case SignatureRequired sign:
                            var credential = (SshPublicKeyCredential)sign.Credential!;
                            engine.ProvideSignature(credential.SignAsync(sign.Algorithm, sign.Data).AsTask().GetAwaiter().GetResult());
                            break;
                        case KeyExchangeCompleted:
                            exchanges++;
                            break;
                        case Authenticated:
                            channel = engine.OpenChannel(new SessionOpenData());
                            break;
                        case ChannelOpened:
                            engine.SendChannelRequest(channel, new ExecRequest($"head -c {Length} /dev/zero; exit 7"), wantReply: true);
                            break;
                        case ChannelDataReceived data:
                            // sshd -d writes its own notes to the command's standard error.
                            if (data.ExtendedDataType is null)
                            {
                                output.Write(data.Data.Span);
                            }

                            engine.ConsumeData(channel, data.Data.Length);
                            break;
                        case ChannelRequestReceived { Request: ExitStatusRequest exit }:
                            status = exit.Status;
                            break;
                        case ChannelClosed:
                            return true;
                    }

                    return false;
                });
            }
            catch (Exception ex)
            {
                sshd.WaitForExit(2000);
                lock (log)
                {
                    throw new InvalidOperationException(ex.Message + "\n" + log.ToString()[Math.Max(0, log.Length - 3000)..], ex);
                }
            }

            engine.Disconnect();
            socket.Send(engine.Output.Span);
            Assert.True(sshd.WaitForExit(10_000));

            // Waiting with a time limit does not wait for the last of the log to be read; this does.
            sshd.WaitForExit();
            string all;
            lock (log)
            {
                all = log.ToString();
            }

            Assert.Equal(Length, output.Length);
            Assert.Equal(7u, status);
            Assert.True(exchanges > 1, "no rekey");
            Assert.Contains("Accepted publickey", all, StringComparison.Ordinal);
            Assert.Contains("publickey-hostbound-v00@openssh.com", all, StringComparison.Ordinal);
        }
        finally
        {
            if (sshd is { HasExited: false })
            {
                sshd.Kill(entireProcessTree: true);
            }

            sshd?.Dispose();
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa")]
    [InlineData("rsa")]
    [InlineData("password")]
    public Task SshAuthenticatesAndRunsACommand(string method) => Task.Run(() => ServerAgainstSsh(method));

    private static void ServerAgainstSsh(string method)
    {
        Require();
        string directory = Directory.CreateTempSubdirectory("onessh-session-").FullName;
        Process? ssh = null;
        try
        {
            bool password = method == "password";
            const string Secret = "not a secret: test password";
            string userKey = Path.Combine(directory, "user_key");
            string askPass = Path.Combine(directory, "askpass");
            byte[] expected = [];
            if (password)
            {
                File.WriteAllText(askPass, $"#!/bin/sh\necho '{Secret}'\n");
#pragma warning disable CA1416 // the peer is a Unix program
                File.SetUnixFileMode(askPass, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
#pragma warning restore CA1416
            }
            else
            {
                KeyGen("-t", method, "-N", "", "-f", userKey);
                expected = Convert.FromBase64String(File.ReadAllText(userKey + ".pub").Split(' ')[1]);
            }

            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var arguments = new List<string>
            {
                "-F", "/dev/null", "-vv", "-p", ((IPEndPoint)listener.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "RekeyLimit=64K",
                "-o", "IdentityFile=" + (password ? "none" : userKey),
                "-o", "PreferredAuthentications=" + (password ? "password" : "publickey"),
                "-o", password ? "NumberOfPasswordPrompts=1" : "BatchMode=yes",
                "test@127.0.0.1", "the-command",
            };
            ssh = password
                ? Start(Tool("bin/ssh"), arguments, ("SSH_ASKPASS", askPass), ("SSH_ASKPASS_REQUIRE", "force"))
                : Start(Tool("bin/ssh"), arguments);
            Task<string> log = ssh.StandardError.ReadToEndAsync();
            var received = new MemoryStream();
            Task copy = ssh.StandardOutput.BaseStream.CopyToAsync(received);
            ssh.StandardInput.Close();

            Assert.True(listener.Server.Poll(TimeSpan.FromSeconds(10), SelectMode.SelectRead), "ssh did not connect");
            using Socket socket = listener.AcceptSocket();
            socket.NoDelay = true;
            TestHostKey host = TestHostKey.Ed25519Key();
            using var engine = SshEngine.CreateServer(new SshServerEngineOptions
            {
                HostKeys = [host.Public],
                AuthenticationMethods = [password ? "password" : "publickey"],
                Algorithms = SshAlgorithms.Default(SshRole.Server),
            });
            engine.Start(TimeSpan.Zero);
            bool accepted = false;
            int exchanges = 0;
            int sent = 0;
            uint? session = null;

            void Send()
            {
                byte[] block = new byte[8192];

                // The second half waits for the rekey that the first half brings on, so that data crosses it and the client does
                // not leave in the middle of it.
                int limit = exchanges > 1 ? Length : Length / 2;
                while (session is { } channel && sent < limit)
                {
                    int count = engine.SendData(channel, block.AsSpan(0, Math.Min(block.Length, limit - sent)));
                    sent += count;
                    if (count == 0)
                    {
                        return; // until the window or the output buffer has room again
                    }

                    if (sent == Length)
                    {
                        engine.SendChannelRequest(channel, new ExitStatusRequest(3), wantReply: false);
                        engine.SendEof(channel);
                        engine.CloseChannel(channel);
                    }
                }
            }

            try
            {
                Pump(engine, socket, sshEvent =>
                {
                    switch (sshEvent)
                    {
                        case SignatureRequired sign:
                            engine.ProvideSignature(host.Sign(sign.Data.Span, sign.Algorithm));
                            break;
                        case KeyExchangeCompleted:
                            exchanges++;
                            Send();
                            break;
                        case AuthenticationRequested { Attempt: SshPasswordAttempt attempt }:
                            if (CryptographicOperations.FixedTimeEquals(attempt.Password.Span, Encoding.UTF8.GetBytes(Secret)))
                            {
                                accepted = true;
                                engine.AcceptAuthentication(new SshSessionPolicy { AllowExec = true });
                            }
                            else
                            {
                                engine.RejectAuthentication();
                            }

                            break;
                        case AuthenticationRequested { Attempt: SshPublicKeyAttempt attempt }:
                            if (!attempt.PublicKey.Blob.Span.SequenceEqual(expected))
                            {
                                engine.RejectAuthentication();
                            }
                            else if (!attempt.IsSignatureVerified)
                            {
                                engine.AcceptPublicKey();
                            }
                            else
                            {
                                accepted = true;
                                engine.AcceptAuthentication(new SshSessionPolicy { AllowExec = true });
                            }

                            break;
                        case AuthenticationRequested:
                            engine.RejectAuthentication();
                            break;
                        case ChannelOpenRequested open:
                            engine.AcceptChannel(open.Channel);
                            break;
                        case ChannelRequestReceived { Request: ExecRequest } exec:
                            session = exec.Channel;
                            engine.ReplyToChannelRequest(exec.Channel, true);
                            Send();
                            break;
                        case ChannelWindowAvailable:
                            Send();
                            break;
                        case ChannelClosed:
                            return true;
                    }

                    return false;
                }, mayDisconnect: () => sent == Length);
            }
            catch (Exception ex)
            {
                ssh.Kill();
                string said = log.Result;
                throw new InvalidOperationException(ex.Message + "\n" + said[Math.Max(0, said.Length - 3000)..], ex);
            }

            Assert.True(ssh.WaitForExit(10_000));
            copy.Wait();
            Assert.True(ssh.ExitCode == 3, log.Result);
            Assert.True(accepted);
            Assert.Equal(Length, received.Length);
            Assert.True(exchanges > 1, "no rekey");
            Assert.Contains("Authenticated to 127.0.0.1", log.Result, StringComparison.Ordinal);
            Assert.Contains($"using \"{(password ? "password" : "publickey")}\"", log.Result, StringComparison.Ordinal);
        }
        finally
        {
            if (ssh is { HasExited: false })
            {
                ssh.Kill();
            }

            ssh?.Dispose();
            Directory.Delete(directory, recursive: true);
        }
    }
}
