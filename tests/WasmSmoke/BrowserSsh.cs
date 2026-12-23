using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Server;

/// <summary>SSH from inside the browser, through the test host's relay. Each line goes to the console and to the host.</summary>
internal static class BrowserSsh
{
    private const int Transfer = 24 * 1024 * 1024;

    private static readonly TimeSpan CaseTimeout = TimeSpan.FromSeconds(90);

    private static HttpClient http = null!;
    private static Uri socket = null!;
    private static Dictionary<string, string> config = null!;
    private static int failures;

    public static async Task<int> RunAsync(Uri host)
    {
        http = new HttpClient { BaseAddress = host };
        socket = new Uri("ws" + host.AbsoluteUri["http".Length..]);
        try
        {
            config = (await http.GetStringAsync("config")).Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Split(' ', 2)).ToDictionary(pair => pair[0], pair => pair[1]);
            await RunCasesAsync();
        }
        catch (Exception e)
        {
            failures++;
            await Log($"FAIL smoke run: {e}");
        }

        await http.PostAsync($"done?failures={failures}", null);
        return failures;
    }

    private static async Task RunCasesAsync()
    {
        SshAlgorithmPreferences offered = SshAlgorithms.Available(SshAlgorithms.Default(SshRole.Client));
        await Log($"platform browser={OperatingSystem.IsBrowser()}");
        await Log($"offered kex: {string.Join(',', offered.KeyExchange)}");
        await Log($"offered host keys: {string.Join(',', offered.HostKey)}");
        await Log($"offered ciphers: {string.Join(',', offered.Ciphers)}");
        await Log($"offered macs: {string.Join(',', offered.Macs)}");
        await Unsupported();

        if (offered.Ciphers.IsEmpty)
        {
            // Nothing to encrypt with: what is left to show is that the failure says so.
            await Case("no usable cipher is a typed negotiation error", async () =>
            {
                try
                {
                    await using SshConnection connection = await Connect(Settings());
                    throw new InvalidOperationException("connected without a cipher");
                }
                catch (SshNegotiationException e)
                {
                    return e.Message;
                }
            });
            return;
        }

        await Case("publickey login, command, output and exit status", async () =>
        {
            await using SshConnection connection = await Connect(Settings());
            SshResult result = await connection.RunAsync("echo hello from $(uname -s) as $USER; echo to stderr >&2; exit 7");
            Expect(result.ExitStatus == 7 && result.StandardOutput.StartsWith("hello from ", StringComparison.Ordinal), "unexpected result");
            return $"output '{result.StandardOutput.Trim()}', stderr '{result.StandardError.Trim()}', exit status {result.ExitStatus}";
        });

        await Algorithms();
        await Logins();
        await Trust();
        await Transport();
    }

    private static async Task Algorithms()
    {
        SshAlgorithmPreferences all = SshAlgorithms.Default(SshRole.Client);
        foreach (string name in all.KeyExchange.Where(n => !n.StartsWith("ext-info", StringComparison.Ordinal)
            && !n.StartsWith("kex-strict", StringComparison.Ordinal)))
        {
            await Probe("kex", name, a => a with { KeyExchange = [name] });
        }

        foreach (string name in all.Ciphers.Concat(["aes128-cbc", "aes256-cbc"]))
        {
            await Probe("cipher", name, a => a with { Ciphers = [name] });
        }

        // A MAC is only used beside a cipher that does not authenticate.
        string? plain = SshAlgorithms.Available(all).Ciphers.FirstOrDefault(n => n.EndsWith("-ctr", StringComparison.Ordinal));
        foreach (string name in all.Macs)
        {
            if (plain is null)
            {
                await Log($"mac {name}: not tried, no cipher here takes a separate MAC");
            }
            else
            {
                await Probe("mac", name, a => a with { Ciphers = [plain], Macs = [name] });
            }
        }

        foreach (string name in all.HostKey.Where(n => !n.Contains("-cert-", StringComparison.Ordinal) && !n.StartsWith("sk-", StringComparison.Ordinal)))
        {
            // The relayed sshd has a key of every type; any of them is the server.
            await Probe("host key", name, a => a with { HostKey = [name] },
                SshHostKeyVerifiers.Callback((context, _) => ValueTask.FromResult(new SshHostKeyDecision(
                    config["fingerprints.sshd"].Split(',').Contains(context.HostKey.Fingerprint) ? SshHostKeyStatus.Trusted : SshHostKeyStatus.Unknown))));
        }

        await Probe("compression", "zlib@openssh.com", a => a with { Compression = ["zlib@openssh.com"] });
    }

    // One algorithm alone. Not being available is a finding, reported; being offered and then failing is a failure.
    private static async Task Probe(string kind, string name, Func<SshAlgorithmPreferences, SshAlgorithmPreferences> only,
        ISshHostKeyVerifier? verifier = null)
    {
        if (!SshAlgorithms.IsAvailable(name))
        {
            await Log($"{kind} {name}: not available in this build");
            return;
        }

        await Case($"{kind} {name}", async () =>
        {
            SshClientSettings settings = Settings() with { Algorithms = only(SshAlgorithms.Default(SshRole.Client)) };
            settings = verifier is null ? settings : settings with { HostKeyVerifier = verifier };
            await using SshConnection connection = await Connect(settings);
            byte[] data = RandomNumberGenerator.GetBytes(100_000);
            string echoed = await Upload(connection, "sha256sum", data);
            Expect(echoed.StartsWith(Convert.ToHexStringLower(SHA256.HashData(data)), StringComparison.Ordinal), "the data did not arrive as sent");
            return "100000 bytes checked";
        });
    }

    private static async Task Logins()
    {
        foreach ((string label, string key, string? passphrase) in new[]
        {
            ("publickey ed25519 key file", "ed25519", null),
            ("publickey encrypted ed25519 key file", "encrypted", "test passphrase"),
            ("publickey ed25519 key file encrypted with chacha20-poly1305", "chacha", "test passphrase"),
            ("publickey ecdsa key file", "ecdsa", null),
            ("publickey rsa key file", "rsa", null),
        })
        {
            await Try(label, async () =>
            {
                SshCredential credential = SshCredential.Key(SshKeyFile.Read(Convert.FromBase64String(config["key." + key]), passphrase));
                return await Login(Settings() with { Credentials = [credential] });
            });
        }

        await Try("publickey with an OpenSSH user certificate", async () =>
        {
            SshCertificate certificate = SshCertificate.ParseLine(config["certificate.user"]);
            var signer = SshKeyFile.Read(Convert.FromBase64String(config["key.certified"]));
            return await Login(Settings() with { Credentials = [SshCredential.Key(signer, certificate)] });
        });

        SshClientSettings own = Settings("onessh") with
        {
            UserName = "browser",
            HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(config["fingerprint.onessh"]),
        };
        await Case("password", async () =>
            await Login(own with { Credentials = [SshCredential.Password("test password")] }));
        await Case("keyboard-interactive", async () => await Login(own with
        {
            Credentials = [new SshKeyboardInteractiveCredential((_, _, prompts, _) =>
                ValueTask.FromResult<IReadOnlyList<byte[]>>(prompts.Select(_ => Encoding.UTF8.GetBytes("test answer")).ToArray()))],
        }));
        await Case("none", async () => await Login(own with { UserName = "guest", Credentials = [] }));
        await Case("a wrong password is refused with the typed error", async () =>
        {
            try
            {
                await Login(own with { Credentials = [SshCredential.Password("wrong")] });
                throw new InvalidOperationException("the wrong password logged in");
            }
            catch (SshAuthenticationException e)
            {
                return e.Message;
            }
        });
    }

    private static async Task Trust()
    {
        await Case("host key: callback", async () =>
        {
            string seen = "";
            await using SshConnection connection = await Connect(Settings() with
            {
                HostKeyVerifier = SshHostKeyVerifiers.Callback((context, _) =>
                {
                    seen = context.HostKey.Fingerprint;
                    return ValueTask.FromResult(new SshHostKeyDecision(
                        seen == config["fingerprint.sshd"] ? SshHostKeyStatus.Trusted : SshHostKeyStatus.Unknown));
                }),
            });
            return $"saw {seen}";
        });
        await Case("host key: certificate authority", async () =>
        {
            await using SshConnection connection = await Connect(Settings() with
            {
                Algorithms = SshAlgorithms.Default(SshRole.Client) with { HostKey = ["ssh-ed25519-cert-v01@openssh.com"] },
                HostKeyVerifier = SshHostKeyVerifiers.CertificateAuthorities(SshPublicKey.ParseAuthorizedKey(config["ca"])),
            });
            return "certificate accepted";
        });
        await Case("host key: neither pin nor callback knows it", () => Refused<SshHostKeyUnknownException>(
            SshHostKeyVerifiers.Callback((_, _) => ValueTask.FromResult(new SshHostKeyDecision(SshHostKeyStatus.Unknown)))));
        await Case("host key: a different key is pinned", () => Refused<SshHostKeyMismatchException>(
            SshHostKeyVerifiers.Fingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")));
    }

    private static async Task<string> Refused<T>(ISshHostKeyVerifier verifier)
        where T : SshException
    {
        try
        {
            await using SshConnection connection = await Connect(Settings() with { HostKeyVerifier = verifier });
        }
        catch (T e)
        {
            return $"{typeof(T).Name}: {e.Message}";
        }

        throw new InvalidOperationException("the connection was accepted");
    }

    private static async Task Transport()
    {
        await Case("large download", async () =>
        {
            await using SshConnection connection = await Connect(Settings());
            var clock = Stopwatch.StartNew();
            await using SshSession session = await connection.ExecuteAsync($"head -c {Transfer} /dev/zero");
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            for (int count; (count = await session.StandardOutput.ReadAsync(buffer)) > 0; total += count)
            {
                Expect(buffer.AsSpan(0, count).IndexOfAnyExcept((byte)0) < 0, "wrong bytes");
            }

            Expect(total == Transfer && (await session.WaitForExitAsync()).Status == 0, $"got {total} bytes");
            return $"{total} bytes in {clock.Elapsed.TotalSeconds:F1} s";
        });
        await Case("large upload", async () =>
        {
            await using SshConnection connection = await Connect(Settings());
            var clock = Stopwatch.StartNew();
            byte[] data = RandomNumberGenerator.GetBytes(64 * 1024);
            var all = new byte[Transfer];
            for (int at = 0; at < all.Length; at += data.Length)
            {
                data.CopyTo(all, at);
            }

            string digest = await Upload(connection, "sha256sum", all);
            Expect(digest.StartsWith(Convert.ToHexStringLower(SHA256.HashData(all)), StringComparison.Ordinal), "wrong digest");
            return $"{Transfer} bytes in {clock.Elapsed.TotalSeconds:F1} s";
        });
        await Case("cancelling a command leaves the connection usable", async () =>
        {
            await using SshConnection connection = await Connect(Settings());
            using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            try
            {
                await connection.RunAsync("sleep 30", cancel.Token);
                throw new InvalidOperationException("the command was not cancelled");
            }
            catch (OperationCanceledException)
            {
            }

            return (await connection.RunAsync("echo still here")).StandardOutput.Trim();
        });

        // The relay ends the socket after 2 MB towards the browser: without a close handshake, or with an error status.
        foreach (string mode in new[] { "drop", "error", "normal" })
        {
            await Case($"socket ends mid-transfer ({mode}) is a lost connection", async () =>
            {
                await using SshConnection connection = await Connect(Settings(mode: mode));
                await using SshSession session = await connection.ExecuteAsync($"head -c {Transfer} /dev/zero");
                byte[] buffer = new byte[64 * 1024];
                long total = 0;
                try
                {
                    for (int count; (count = await session.StandardOutput.ReadAsync(buffer)) > 0; total += count)
                    {
                    }
                }
                catch (SshDisconnectedException e)
                {
                    return $"after {total} bytes: {e.Reason}, {e.Message} / {e.InnerException?.Message}";
                }

                throw new InvalidOperationException($"the stream ended normally after {total} bytes");
            });
        }

        await Case("what nothing reads is bounded", async () =>
        {
            await using Stream stream = await SshWebSocket.Transport(Address("sshd", "flood"), maxBufferedBytes: 1024 * 1024)(default);
            await Task.Delay(TimeSpan.FromSeconds(3));
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            try
            {
                for (int count; (count = await stream.ReadAsync(buffer)) > 0; total += count)
                {
                }
            }
            catch (IOException e)
            {
                Expect(total <= 1024 * 1024, $"held {total} bytes");
                return $"held {total} bytes, then: {e.Message}";
            }

            throw new InvalidOperationException($"the flood ended normally after {total} bytes");
        });
    }

    // Each of these is something a browser lacks, and must say so.
    private static async Task Unsupported()
    {
#pragma warning disable CA1416 // The analyzer says the same; this shows the error at run time.
        await Lacks("server", () => SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0),
            new SshServerSettings { HostKeys = [], Authenticator = SshAuthenticators.AuthorizedKeys("none") }));
        await Lacks("TCP transport", () => SshConnection.ConnectAsync(Settings() with { OpenTransport = null }));
        await Lacks("one-line calls", () => Ssh.ConnectAsync("user@example.test"));
        await Lacks("known_hosts verifier", () => Task.FromResult(SshHostKeyVerifiers.KnownHosts()));
        await Lacks("known_hosts file", () => Task.FromResult(SshKnownHosts.Read("known_hosts")));
        await Lacks("ssh_config", () => SshConfig.ResolveAsync(new SshConfigRequest { Host = "h", LocalUserName = "u", HomeDirectory = "/" }));
        await Lacks("proxy command", () => SshProxyCommand.Transport("true")(default).AsTask());
        await Lacks("process backend", () => new RecursiveAI.OneSsh.Terminal.SshProcessBackend().StartAsync(
            new RecursiveAI.OneSsh.Terminal.SshProcessRequest()).AsTask());
        await Lacks("console", () => Task.FromResult(RecursiveAI.OneSsh.Terminal.SshConsole.Open()));
#pragma warning restore CA1416

        if (SshAlgorithms.Available(SshAlgorithms.Default(SshRole.Client)).Ciphers.IsEmpty)
        {
            return;
        }

#pragma warning disable CA1416
        await using SshConnection connection = await Connect(Settings());
        await Lacks("local forward", () => connection.ForwardLocalAsync(new IPEndPoint(IPAddress.Loopback, 0), "localhost", 22));
        await Lacks("dynamic forward", () => connection.ForwardDynamicAsync(new IPEndPoint(IPAddress.Loopback, 0)));
        await Lacks("remote forward", () => connection.ForwardRemoteAsync("localhost", 0, "localhost", 22));
        await Lacks("ssh-agent", () => connection.OpenShellWithAgentAsync("/agent"));
        await Lacks("copying a local file", () => connection.UploadAsync("local", "remote"));
        await Lacks("shell on a console", () => connection.ShellAsync());
#pragma warning restore CA1416
    }

    private static Task Lacks(string what, Func<Task> call) => Case($"unsupported: {what}", async () =>
    {
        try
        {
            await call();
        }
        catch (PlatformNotSupportedException e)
        {
            return e.Message;
        }

        throw new InvalidOperationException("it did not fail");
    });

    private static Uri Address(string to, string mode) => new(socket, $"ssh?to={to}&mode={mode}");

    private static SshClientSettings Settings(string to = "sshd", string mode = "relay") => new()
    {
        Host = "test-server",
        UserName = config["user"],
        Credentials = [SshCredential.Key(SshKeyFile.Read(Convert.FromBase64String(config["key.ed25519"])))],
        HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(config["fingerprint.sshd"]),
        OpenTransport = SshWebSocket.Transport(Address(to, mode)),
    };

    private static Task<SshConnection> Connect(SshClientSettings settings) => SshConnection.ConnectAsync(settings);

    private static async Task<string> Login(SshClientSettings settings)
    {
        await using SshConnection connection = await Connect(settings);
        SshResult result = await connection.RunAsync("echo logged in");
        Expect(result.ExitStatus == 0, "the command failed");
        return result.StandardOutput.Trim();
    }

    private static async Task<string> Upload(SshConnection connection, string command, byte[] data)
    {
        await using SshSession session = await connection.ExecuteAsync(command);
        using var output = new MemoryStream();
        Task read = session.StandardOutput.CopyToAsync(output);
        await session.StandardInput.WriteAsync(data);
        await session.StandardInput.DisposeAsync();
        await read;
        Expect((await session.WaitForExitAsync()).Status == 0, "the command failed");
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static async Task Case(string name, Func<Task<string>> run)
    {
        try
        {
            string detail = await run().WaitAsync(CaseTimeout);
            await Log($"ok   {name}: {detail}");
        }
        catch (Exception e)
        {
            failures++;
            await Log($"FAIL {name}: {e.GetType().Name}: {e.Message} {e.InnerException?.Message}");
        }
    }

    // For what may or may not work in a browser: the outcome is a finding either way, as long as a failure is a typed one.
    private static async Task Try(string name, Func<Task<string>> run)
    {
        try
        {
            string detail = await run().WaitAsync(CaseTimeout);
            await Log($"ok   {name}: {detail}");
        }
        catch (Exception e) when (e is PlatformNotSupportedException or NotSupportedException or CryptographicException or SshException)
        {
            await Log($"no   {name}: {e.GetType().Name}: {e.Message}");
        }
        catch (Exception e)
        {
            failures++;
            await Log($"FAIL {name}: {e}");
        }
    }

    private static async Task Log(string line)
    {
        line = line.ReplaceLineEndings(" | ");
        Console.WriteLine(line);
        await http.PostAsync("log", new StringContent(line));
    }
}
