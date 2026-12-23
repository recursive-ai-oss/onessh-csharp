using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Cryptography;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace OneSsh.Tests;

/// <summary>The transport against a local OpenSSH, both ways, with a forced rekey while channel data flows. Skipped unless
/// ONESSH_OPENSSH names an OpenSSH installation (with bin/ and sbin/). Authentication and the channel are a few messages written
/// by hand here; what is under test is the transport beneath them. Servers listen on loopback only.</summary>
public class OpenSshInteropTests
{
    private const int Down = 400_000;
    private const int Up = 100_000;
    private const string Gcm = "aes128-gcm@openssh.com";

    private static readonly string? OpenSsh = Environment.GetEnvironmentVariable("ONESSH_OPENSSH");

    private sealed record Case(string Kex, string Cipher, string? Mac, string HostKey, string Compression = "none")
    {
        public override string ToString() => $"{Kex}|{Cipher}|{Mac}|{HostKey}|{Compression}";

        public static Case Parse(string text)
        {
            string[] part = text.Split('|');
            return new Case(part[0], part[1], part[2].Length == 0 ? null : part[2], part[3], part[4]);
        }
    }

    public static TheoryData<string> Cases()
    {
        SshAlgorithmPreferences all = SshAlgorithms.Available(SshAlgorithms.Legacy(SshRole.Client));
        var cases = new List<Case>();
        cases.AddRange(all.KeyExchange.Select(kex => new Case(kex, Gcm, null, "ssh-ed25519")));
        foreach (string cipher in all.Ciphers)
        {
            bool aead = CipherSpec.Find(cipher)!.Value.IsAead;
            cases.Add(new Case("curve25519-sha256", cipher, aead ? null : "hmac-sha2-256-etm@openssh.com", "ssh-ed25519"));
        }

        string nonAead = SshAlgorithms.IsAvailable("aes128-ctr") ? "aes128-ctr" : "aes128-cbc";
        cases.AddRange(all.Macs.Select(mac => new Case("curve25519-sha256", nonAead, mac, "ssh-ed25519")));
        string[] hostKeys =
        [
            "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa",
            "ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com",
        ];
        cases.AddRange(hostKeys.Select(hostKey => new Case("curve25519-sha256", Gcm, null, hostKey)));
        cases.Add(new Case("curve25519-sha256", Gcm, null, "ssh-ed25519", "zlib@openssh.com"));

        var data = new TheoryData<string>();
        foreach (Case c in cases.Distinct())
        {
            data.Add(c.ToString());
        }

        return data;
    }

    private static bool Peer(string kind, string name) =>
        Run(Tool("bin/ssh"), ["-Q", kind]).Output.Split('\n').Contains(name);

    private static string Tool(string relative) => Path.Combine(OpenSsh!, relative);

    private static (int Code, string Output) Run(string file, IEnumerable<string> arguments)
    {
        using Process process = Start(file, arguments);
        Task<string> error = process.StandardError.ReadToEndAsync();
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, output + error.Result);
    }

    private static Process Start(string file, IEnumerable<string> arguments)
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
        return Process.Start(start)!;
    }

    private static bool Skip(Case c)
    {
        if (OpenSsh is null)
        {
            Assert.Skip("Set ONESSH_OPENSSH to an OpenSSH installation to run this.");
        }

        if (!Peer("kex", c.Kex) || !Peer("cipher", c.Cipher) || (c.Mac is not null && !Peer("mac", c.Mac))
            || !(Peer("HostKeyAlgorithms", c.HostKey) || Peer("sig", c.HostKey)))
        {
            Assert.Skip("The installed OpenSSH does not have this algorithm.");
        }

        return false;
    }

    private static SshAlgorithmPreferences Only(SshRole role, Case c)
    {
        SshAlgorithmPreferences set = SshAlgorithms.Legacy(role);
        return set with
        {
            KeyExchange = [c.Kex],
            Ciphers = [c.Cipher],
            Macs = c.Mac is null ? set.Macs : [c.Mac],
            HostKey = [c.HostKey],
            Compression = [c.Compression],
        };
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    // The socket pump: moves bytes and time until the condition holds.
    private static void Pump(TestPeer peer, Socket socket, Func<bool> done, Stopwatch clock)
    {
        byte[] buffer = new byte[65536];
        while (!done())
        {
            if (peer.Error is not null)
            {
                throw new InvalidOperationException("The transport closed: " + peer.Error.Message);
            }

            byte[] output = peer.TakeOutput();
            for (int sent = 0; sent < output.Length;)
            {
                sent += socket.Send(output.AsSpan(sent));
            }

            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(60), "timed out");
            if (socket.Poll(TimeSpan.FromMilliseconds(20), SelectMode.SelectRead))
            {
                int read = socket.Receive(buffer);
                if (read == 0)
                {
                    break;
                }

                peer.Now = clock.Elapsed;
                peer.Receive(buffer.AsSpan(0, read));
            }

            peer.Advance(clock.Elapsed);
        }
    }

    private static byte[] Payload(Action<SshWriter> write)
    {
        using var writer = new SshWriter();
        write(writer);
        return writer.ToArray();
    }

    private static uint UInt32(byte[] payload, int offset) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(offset));

    [Theory]
    [MemberData(nameof(Cases))]
    public Task ClientAgainstSshd(string text) => Task.Run(() => CheckClientAgainstSshd(text));

    private static void CheckClientAgainstSshd(string text)
    {
        var c = Case.Parse(text);
        Skip(c);
        string directory = Directory.CreateTempSubdirectory("onessh-interop-").FullName;
        Process? sshd = null;
        try
        {
            (string type, int bits) = c.HostKey switch
            {
                _ when c.HostKey.StartsWith("ecdsa", StringComparison.Ordinal) =>
                    ("ecdsa", int.Parse(c.HostKey.AsSpan("ecdsa-sha2-nistp".Length, 3), System.Globalization.CultureInfo.InvariantCulture)),
                _ when c.HostKey.Contains("rsa", StringComparison.Ordinal) => ("rsa", 3072),
                _ => ("ed25519", 256),
            };
            string hostKey = Path.Combine(directory, "host_key");
            Assert.Equal(0, Run(Tool("bin/ssh-keygen"), ["-q", "-t", type, "-b", bits.ToString(System.Globalization.CultureInfo.InvariantCulture), "-N", "", "-f", hostKey]).Code);
            var config = new StringBuilder();
            int port = FreePort();
            TestHostKey user = TestHostKey.Ed25519Key();
            File.WriteAllText(Path.Combine(directory, "authorized_keys"), "ssh-ed25519 " + Convert.ToBase64String(user.PublicKey.Blob.Span) + "\n");
            config.AppendLine($"Port {port}\nListenAddress 127.0.0.1\nHostKey {hostKey}");
            if (c.HostKey.Contains("-cert-", StringComparison.Ordinal))
            {
                string authority = Path.Combine(directory, "ca");
                Assert.Equal(0, Run(Tool("bin/ssh-keygen"), ["-q", "-t", "ed25519", "-N", "", "-f", authority]).Code);
                Assert.Equal(0, Run(Tool("bin/ssh-keygen"), ["-q", "-s", authority, "-h", "-I", "host", "-n", "localhost", hostKey + ".pub"]).Code);
                config.AppendLine($"HostCertificate {hostKey}-cert.pub");
            }

            config.AppendLine($"AuthorizedKeysFile {directory}/authorized_keys\nPidFile {directory}/sshd.pid\nStrictModes no\nUsePAM no");
            config.AppendLine($"KexAlgorithms {c.Kex}\nCiphers {c.Cipher}\nHostKeyAlgorithms {c.HostKey}\nCompression yes\nRekeyLimit 64K\nLogLevel DEBUG3");
            if (c.Mac is not null)
            {
                config.AppendLine($"MACs {c.Mac}");
            }

            string configPath = Path.Combine(directory, "sshd_config");
            File.WriteAllText(configPath, config.ToString());
            sshd = Start(Tool("sbin/sshd"), ["-f", configPath, "-D", "-d", "-e"]);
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
            using TestPeer client = TestPeer.Client(o => o with { Algorithms = Only(SshRole.Client, c) });
            client.Start();
            var clock = Stopwatch.StartNew();
            try
            {
                TalkAsClient(client, socket, clock, user);
            }
            catch (Exception ex)
            {
                sshd.WaitForExit(2000);
                lock (log)
                {
                    throw new InvalidOperationException(ex.Message + "\n" + log.ToString()[Math.Max(0, log.Length - 3000)..], ex);
                }
            }

            client.Transport.SendDisconnect(SshDisconnectReason.ByApplication, "done");
            socket.Send(client.TakeOutput());
            Assert.True(sshd.WaitForExit(10_000));

            // Waiting with a time limit does not wait for the last of the log to be read; this does.
            sshd.WaitForExit();
            string all;
            lock (log)
            {
                all = log.ToString();
            }

            Assert.Contains($"kex: algorithm: {c.Kex}", all, StringComparison.Ordinal);
            Assert.Contains($"kex: host key algorithm: {c.HostKey}", all, StringComparison.Ordinal);
            Assert.Contains($"cipher: {c.Cipher} MAC: {c.Mac ?? "<implicit>"} compression: {c.Compression}", all, StringComparison.Ordinal);
            Assert.True(all.Split("SSH2_MSG_NEWKEYS received").Length > 2, "no rekey seen by sshd");
            Assert.True(client.Exchanges > 1);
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

    // RFC 4252 §7 public key authentication, then a session running a command (RFC 4254 §6).
    private static void TalkAsClient(TestPeer client, Socket socket, Stopwatch clock, TestHostKey user)
    {
        Pump(client, socket, () => client.AuthenticationStarted, clock);
        client.SendPayload(new ServiceRequestMessage("ssh-userauth").ToPayload());
        Pump(client, socket, () => client.Dispatched.Any(p => p[0] == 6), clock);
        string name = Environment.UserName;
        byte[] request = Payload(w =>
        {
            w.WriteByte(50);
            w.WriteString(Encoding.UTF8.GetBytes(name));
            w.WriteString("ssh-connection");
            w.WriteString("publickey");
            w.WriteByte(1);
            w.WriteString("ssh-ed25519");
            w.WriteString(user.PublicKey.Blob.Span);
        });
        byte[] signed = Payload(w =>
        {
            w.WriteString(client.SessionId.Span);
            w.WriteRaw(request);
        });
        client.SendPayload(Payload(w =>
        {
            w.WriteRaw(request);
            w.WriteString(user.Sign(signed, "ssh-ed25519"));
        }));
        Pump(client, socket, () => client.Dispatched.Any(p => p[0] is 51 or 52), clock);
        Assert.Contains(client.Dispatched, p => p[0] == 52);
        client.Authenticate();

        client.SendPayload(Payload(w =>
        {
            w.WriteByte(90);
            w.WriteString("session");
            w.WriteUInt32(0);
            w.WriteUInt32(16 << 20);
            w.WriteUInt32(32768);
        }));
        Pump(client, socket, () => client.Dispatched.Any(p => p[0] == 91), clock);
        byte[] confirmation = client.Dispatched.First(p => p[0] == 91);
        uint channel = UInt32(confirmation, 5);
        client.SendPayload(Payload(w =>
        {
            w.WriteByte(98);
            w.WriteUInt32(channel);
            w.WriteString("exec");
            w.WriteByte(0);
            w.WriteString($"head -c {Down} /dev/zero; wc -c");
        }));

        long Window() => UInt32(confirmation, 9) + client.Dispatched.Where(p => p[0] == 93).Sum(p => (long)UInt32(p, 5));
        long sent = 0;
        bool rekeyed = false;
        Pump(client, socket, () =>
        {
            // Our own rekey with data still to come, beside those the peer's RekeyLimit starts.
            if (!rekeyed && client.Dispatched.Where(p => p[0] == 94).Sum(p => (long)p.Length) > Down / 2)
            {
                rekeyed = true;
                client.Transport.RequestKeyExchange();
            }

            while (sent < Up && Window() - sent >= 4096)
            {
                int size = (int)Math.Min(4096, Up - sent);
                client.SendPayload(Payload(w =>
                {
                    w.WriteByte(94);
                    w.WriteUInt32(channel);
                    w.WriteString(new byte[size]);
                }));
                sent += size;
                if (sent == Up)
                {
                    client.SendPayload(Payload(w =>
                    {
                        w.WriteByte(96);
                        w.WriteUInt32(channel);
                    }));
                }
            }

            return client.Dispatched.Any(p => p[0] == 97);
        }, clock);

        byte[] output = client.Dispatched.Where(p => p[0] == 94).SelectMany(p => p.Skip(9)).ToArray();
        string count = Up.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(Down, output.AsSpan().LastIndexOf((byte)0) + 1);
        Assert.Equal(count, Encoding.ASCII.GetString(output.AsSpan(Down)).Trim());
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public Task ServerAgainstSsh(string text) => Task.Run(() => CheckServerAgainstSsh(text));

    private static void CheckServerAgainstSsh(string text)
    {
        var c = Case.Parse(text);
        Skip(c);
        TestHostKey key = c.HostKey switch
        {
            "ssh-ed25519" => TestHostKey.Ed25519Key(),
            "ssh-ed25519-cert-v01@openssh.com" => TestHostKey.Ed25519Certificate(),
            "ecdsa-sha2-nistp256" => TestHostKey.Ecdsa(256),
            "ecdsa-sha2-nistp384" => TestHostKey.Ecdsa(384),
            "ecdsa-sha2-nistp521" => TestHostKey.Ecdsa(521),
            "rsa-sha2-256" or "rsa-sha2-512" or "ssh-rsa" => TestHostKey.Rsa(),
            _ => null!,
        };
        if (key is null)
        {
            Assert.Skip("Certificates of this key type are covered by the client direction.");
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        // ssh believes a host certificate only from an authority it has been told about.
        string knownHosts = Path.GetTempFileName();
        if (key.Authority is { } authority)
        {
            File.WriteAllText(knownHosts, "@cert-authority * ssh-ed25519 " + Convert.ToBase64String(authority.Blob.Span) + "\n");
        }

        var arguments = new List<string>
        {
            "-F", "/dev/null", "-vvv",
            "-p", ((IPEndPoint)listener.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-o", "UserKnownHostsFile=" + knownHosts, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "IdentityFile=none", "-o", "BatchMode=yes",
            "-o", $"KexAlgorithms={c.Kex}", "-o", $"Ciphers={c.Cipher}", "-o", $"HostKeyAlgorithms={c.HostKey}",
            "-o", "RekeyLimit=64K", "-o", $"Compression={(c.Compression == "none" ? "no" : "yes")}",
        };
        if (c.Mac is not null)
        {
            arguments.AddRange(["-o", $"MACs={c.Mac}"]);
        }

        arguments.AddRange(["test@127.0.0.1", "exec-something"]);
        using Process ssh = Start(Tool("bin/ssh"), arguments);
        Task<string> log = ssh.StandardError.ReadToEndAsync();
        var received = new MemoryStream();
        Task copy = ssh.StandardOutput.BaseStream.CopyToAsync(received);
        Task feed = Task.Run(async () =>
        {
            await ssh.StandardInput.BaseStream.WriteAsync(new byte[Up]);
            ssh.StandardInput.Close();
        });
        try
        {
            Assert.True(listener.Server.Poll(TimeSpan.FromSeconds(10), SelectMode.SelectRead), "ssh did not connect");
            using Socket socket = listener.AcceptSocket();
            socket.NoDelay = true;
            using TestPeer server = TestPeer.Server(o => o with { Algorithms = Only(SshRole.Server, c) }, key);
            server.Start();
            var clock = Stopwatch.StartNew();
            try
            {
                TalkAsServer(server, socket, clock);
            }
            catch (Exception ex)
            {
                ssh.Kill();
                string said = log.Result;
                throw new InvalidOperationException(ex.Message + "\n" + said[Math.Max(0, said.Length - 3000)..], ex);
            }

            Assert.True(ssh.WaitForExit(10_000));
            Task.WaitAll(copy, feed);
            Assert.True(ssh.ExitCode == 0, log.Result);
            Assert.Equal(Down, received.Length);
            string all = log.Result;
            Assert.Contains($"kex: algorithm: {c.Kex}", all, StringComparison.Ordinal);
            Assert.Contains($"kex: host key algorithm: {c.HostKey}", all, StringComparison.Ordinal);
            Assert.Contains($"cipher: {c.Cipher} MAC: {c.Mac ?? "<implicit>"} compression: {c.Compression}", all, StringComparison.Ordinal);
            Assert.True(all.Split("SSH2_MSG_NEWKEYS received").Length > 2, "no rekey seen by ssh");
            Assert.True(server.Exchanges > 1);
        }
        finally
        {
            if (!ssh.HasExited)
            {
                ssh.Kill();
            }

            File.Delete(knownHosts);
        }
    }

    // Accepts any user, then a session: swallows the input, sends the output, the exit status and the close.
    private static void TalkAsServer(TestPeer server, Socket socket, Stopwatch clock)
    {
        int handled = 0;
        uint peer = 0;
        long window = 0;
        long got = 0;
        int sent = 0;
        bool exec = false, inputEnded = false, closed = false, rekeyed = false;
        Pump(server, socket, () =>
        {
            while (handled < server.Dispatched.Count)
            {
                byte[] message = server.Dispatched[handled++];
                switch (message[0])
                {
                    case 5:
                        server.SendPayload(new ServiceAcceptMessage("ssh-userauth").ToPayload());
                        break;
                    case 50:
                        server.SendPayload([52]);
                        server.Authenticate();
                        break;
                    case 90:
                        var reader = new SshReader(message.AsSpan(1));
                        _ = reader.ReadString();
                        peer = reader.ReadUInt32();
                        window = reader.ReadUInt32();
                        server.SendPayload(Payload(w =>
                        {
                            w.WriteByte(91);
                            w.WriteUInt32(peer);
                            w.WriteUInt32(0);
                            w.WriteUInt32(16 << 20);
                            w.WriteUInt32(32768);
                        }));
                        break;
                    case 93:
                        window += UInt32(message, 5);
                        break;
                    case 98:
                        var request = new SshReader(message.AsSpan(5));
                        if (request.ReadAscii() == "exec")
                        {
                            exec = true;
                            server.SendPayload(Payload(w =>
                            {
                                w.WriteByte(99);
                                w.WriteUInt32(peer);
                            }));
                        }

                        break;
                    case 94:
                        got += UInt32(message, 5);
                        break;
                    case 96:
                        inputEnded = true;
                        break;
                    case 97:
                        closed = true;
                        break;
                }
            }

            // A little at a time, so that rekeys happen with data still to go.
            if (exec && sent < Down && window - sent >= 4096 && server.Transport.PendingOutputBytes < 16384)
            {
                int size = Math.Min(4096, Down - sent);
                server.SendPayload(Payload(w =>
                {
                    w.WriteByte(94);
                    w.WriteUInt32(peer);
                    w.WriteString(new byte[size]);
                }));
                sent += size;
            }

            if (!rekeyed && sent > Down / 2)
            {
                rekeyed = true;
                server.Transport.RequestKeyExchange();
            }

            if (sent == Down && inputEnded)
            {
                sent++;
                server.SendPayload(Payload(w =>
                {
                    w.WriteByte(98);
                    w.WriteUInt32(peer);
                    w.WriteString("exit-status");
                    w.WriteByte(0);
                    w.WriteUInt32(0);
                }));
                foreach (byte number in (byte[])[96, 97])
                {
                    server.SendPayload(Payload(w =>
                    {
                        w.WriteByte(number);
                        w.WriteUInt32(peer);
                    }));
                }
            }

            // ssh may disconnect while it is still exchanging keys, with its channel close queued behind that and never sent.
            // What it got and how it exited are checked by the caller either way.
            return closed || (sent > Down && server.Error is SshDisconnectedException { Reason: SshDisconnectReason.ByApplication });
        }, clock);
        Assert.Equal(Up, got);
    }
}
