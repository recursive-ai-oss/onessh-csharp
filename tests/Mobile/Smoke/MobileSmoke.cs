using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal;

/// <summary>What the Android and iOS smoke apps both run, against the server in <c>../Server</c>.</summary>
internal sealed class MobileSmoke
{
    private static readonly TimeSpan StepTimeout = TimeSpan.FromSeconds(90);

    private readonly Dictionary<string, string> _config = new(StringComparer.Ordinal);
    private readonly string _directory;
    private readonly Action<string> _log;
    private int _passed;
    private int _failed;

    private MobileSmoke(string config, string directory, Action<string> log)
    {
        foreach (string line in config.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int equals = line.IndexOf('=', StringComparison.Ordinal);
            _config[line[..equals]] = line[(equals + 1)..].Trim();
        }

        _directory = directory;
        _log = log;
    }

    /// <summary>Runs every step, one line each, and ends with a count. True when all passed.</summary>
    /// <param name="config">The server's <c>key=value</c> lines, base64-encoded.</param>
    /// <param name="directory">A folder of the app's own.</param>
    /// <param name="log">Where the lines go.</param>
    public static async Task<bool> RunAsync(string config, string directory, Action<string> log)
    {
        var smoke = new MobileSmoke(Encoding.UTF8.GetString(Convert.FromBase64String(config)), directory, log);
        try
        {
            await smoke.StepsAsync();
        }
        catch (Exception e)
        {
            smoke._failed++;
            log("FAIL outside a step: " + e);
        }

        log($"DONE passed={smoke._passed} failed={smoke._failed}");
        return smoke._failed == 0;
    }

    private string Host => _config["host"];

    private int Port => int.Parse(_config["port"], System.Globalization.CultureInfo.InvariantCulture);

    private byte[] KeyFile(string name) => Convert.FromBase64String(_config[name]);

    private ISshHostKeyVerifier Pinned => SshHostKeyVerifiers.Fingerprint(_config["fingerprint.ed25519"]);

    private async Task Step(string name, Func<CancellationToken, Task<string>> run)
    {
        using var timeout = new CancellationTokenSource(StepTimeout);
        try
        {
            string detail = await Task.Run(() => run(timeout.Token)).WaitAsync(StepTimeout);
            _passed++;
            _log($"PASS {name}: {detail}");
        }
        catch (Exception e)
        {
            _failed++;
            _log($"FAIL {name}: {e.GetType().Name}: {e.Message}");
            _log(e.ToString());
        }
    }

    private static void Check(bool condition, string what)
    {
        if (!condition)
        {
            throw new InvalidOperationException(what);
        }
    }

    private static async Task<T> Throws<T>(Func<Task> run)
        where T : Exception
    {
        try
        {
            await run();
        }
        catch (T expected)
        {
            return expected;
        }

        throw new InvalidOperationException($"no {typeof(T).Name}");
    }

    private static string FirstLine(Exception e) => e.Message.ReplaceLineEndings(" ");

    private async Task<SshClientSettings> Settings(ISshHostKeyVerifier verifier, string keyName = "key.ed25519")
    {
        await Task.Yield();
        return new SshClientSettings
        {
            Host = Host,
            Port = Port,
            UserName = "smoke",
            Credentials = [SshCredential.PrivateKey(KeyFile(keyName))],
            HostKeyVerifier = verifier,
        };
    }

    private static async Task<string> Echo(SshClientSettings settings, CancellationToken token)
    {
        await using SshConnection connection = await SshConnection.ConnectAsync(settings, token);
        SshResult result = await connection.RunAsync("echo hello from a phone", token);
        Check(result.StandardOutput == "hello from a phone", "output: " + result.StandardOutput);
        Check(result.ExitStatus == 0, "exit status " + result.ExitStatus);
        return "ok";
    }

    private async Task StepsAsync()
    {
        _log($"system: {Environment.OSVersion} {System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}, "
            + System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription);

        foreach (string key in new[] { "ed25519", "ecdsa", "rsa" })
        {
            await Step($"pinned host key, {key} user key, command", async token =>
                await Echo(await Settings(Pinned, "key." + key), token));
        }

        await Step("command output, standard error and non-zero exit status", async token =>
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(await Settings(Pinned), token);
            SshResult result = await connection.RunAsync("fail", token);
            Check(result.ExitStatus == 3 && result.StandardError == "failing as asked" && !result.IsSuccess,
                $"status {result.ExitStatus}, error '{result.StandardError}'");
            return "exit status 3";
        });

        await Step("password login", async token =>
        {
            SshClientSettings settings = await Settings(Pinned);
            await Echo(settings with { Credentials = [SshCredential.Password(_config["password"])] }, token);
            SshAuthenticationException refused = await Throws<SshAuthenticationException>(() =>
                Echo(settings with { Credentials = [SshCredential.Password("wrong")] }, token));
            return "accepted; a wrong password raises " + refused.GetType().Name;
        });

        string knownHosts = Path.Combine(_directory, "known_hosts");
        File.Delete(knownHosts);

        await Step("unknown host key refused (empty known_hosts)", async token =>
        {
            SshClientSettings settings = await Settings(SshHostKeyVerifiers.KnownHosts(knownHosts));
            SshHostKeyUnknownException e = await Throws<SshHostKeyUnknownException>(() => Echo(settings, token));
            return FirstLine(e);
        });

        await Step("AcceptNew records into known_hosts, then KnownHosts trusts it", async token =>
        {
            await Echo(await Settings(SshHostKeyVerifiers.AcceptNew(knownHosts)), token);
            Check(File.ReadAllText(knownHosts).Contains("ssh-", StringComparison.Ordinal), "nothing recorded");
            await Echo(await Settings(SshHostKeyVerifiers.KnownHosts(knownHosts)), token);
            return $"{File.ReadAllLines(knownHosts).Length} line(s) in {knownHosts}";
        });

        await Step("changed host key refused (known_hosts holds another)", async token =>
        {
            File.WriteAllText(knownHosts, $"[{Host}]:{Port} {_config["other"]}\n");
            SshClientSettings settings = await Settings(SshHostKeyVerifiers.AcceptNew(knownHosts));
            SshHostKeyMismatchException e = await Throws<SshHostKeyMismatchException>(() => Echo(settings, token));
            return FirstLine(e);
        });

        await Step("wrong pinned fingerprint refused", async token =>
        {
            SshClientSettings settings = await Settings(SshHostKeyVerifiers.Fingerprint(_config["fingerprint.other"]));
            SshHostKeyMismatchException e = await Throws<SshHostKeyMismatchException>(() => Echo(settings, token));
            return e.GetType().Name;
        });

        await Step("8 MB to the server and back through a session", async token =>
        {
            byte[] sent = RandomNumberGenerator.GetBytes(8 * 1024 * 1024);
            var watch = System.Diagnostics.Stopwatch.StartNew();
            await using SshConnection connection = await SshConnection.ConnectAsync(await Settings(Pinned), token);
            await using SshSession session = await connection.ExecuteAsync("cat", token);
            var received = new MemoryStream();
            Task reading = session.StandardOutput.CopyToAsync(received, token);
            await session.StandardInput.WriteAsync(sent, token);
            await session.StandardInput.DisposeAsync();
            await reading;
            SshExit exit = await session.WaitForExitAsync(token);
            Check(exit.Status == 0, "exit status " + exit.Status);
            Check(received.ToArray().AsSpan().SequenceEqual(sent), $"{received.Length} bytes came back, or other bytes");
            return $"equal, {watch.ElapsedMilliseconds} ms (not a benchmark)";
        });

        await Step("local forward, 1 MB both ways", async token =>
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(await Settings(Pinned), token);
            int echoPort = int.Parse(_config["echo"], System.Globalization.CultureInfo.InvariantCulture);
            await using SshForward forward = await connection.ForwardLocalAsync(new IPEndPoint(IPAddress.Loopback, 0), "127.0.0.1", echoPort, token);
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, forward.BoundPort, token);
            NetworkStream stream = client.GetStream();
            byte[] sent = RandomNumberGenerator.GetBytes(1024 * 1024);
            byte[] received = new byte[sent.Length];
            Task writing = stream.WriteAsync(sent, token).AsTask();
            await stream.ReadExactlyAsync(received, token);
            await writing;
            Check(received.AsSpan().SequenceEqual(sent), "other bytes came back");
            return "equal through port " + forward.BoundPort;
        });

        await OneLineCallAsync();
        await NotOnAPhoneAsync();
        await AlgorithmsAsync();
    }

    // The one-line calls read an ssh environment, which an app does not have. They must still say what to do.
    private async Task OneLineCallAsync()
    {
        await Step("one-line Ssh.RunAsync without an ~/.ssh: typed, says what to do", async token =>
        {
            SshHostKeyUnknownException e = await Throws<SshHostKeyUnknownException>(() => Ssh.RunAsync($"ssh://smoke@{Host}:{Port}", "echo x", token));
            return FirstLine(e);
        });
    }

    private async Task NotOnAPhoneAsync()
    {
        await Step("process backend: PlatformNotSupportedException", async token =>
        {
            PlatformNotSupportedException e = await Throws<PlatformNotSupportedException>(async () =>
                await new SshProcessBackend().StartAsync(new SshProcessRequest(), token));
            return FirstLine(e);
        });

        await Step("console: PlatformNotSupportedException", async token =>
        {
            PlatformNotSupportedException open = await Throws<PlatformNotSupportedException>(() =>
            {
                SshConsole.Open().Dispose();
                return Task.CompletedTask;
            });
            await using SshConnection connection = await SshConnection.ConnectAsync(await Settings(Pinned), token);
            await Throws<PlatformNotSupportedException>(() => connection.ShellAsync(token));
            return FirstLine(open);
        });

        await Step("server with a process backend and a PTY request: refused, no crash", async token =>
        {
            using var hostKey = new SshHostKey(SshKeyFile.Read(KeyFile("key.host")));
            await using SshServerListener server = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
            {
                HostKeys = [hostKey],
                Authenticator = SshAuthenticators.Password((_, _, _) => new(new SshPrincipal("smoke"))),
                Policy = new SshSessionPolicy { AllowShell = true, AllowExec = true, AllowPty = true },
            }.WithProcesses(), token);
            var settings = new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = server.LocalEndPoint.Port,
                UserName = "smoke",
                Credentials = [SshCredential.Password("x")],
                HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            };
            var said = new List<string>();
            for (int round = 0; round < 2; round++)
            {
                // The second round shows that the server is still there.
                await using SshConnection connection = await SshConnection.ConnectAsync(settings, token);
                try
                {
                    await using SshSession session = await connection.OpenShellAsync(
                        new PtyRequest("xterm", 80, 24, 0, 0, default), cancellationToken: token);
                    await session.StandardInput.DisposeAsync();
                    var error = new MemoryStream();
                    Task reading = session.StandardError.CopyToAsync(error, token);
                    await session.StandardOutput.CopyToAsync(Stream.Null, token);
                    await reading;
                    SshExit exit = await session.WaitForExitAsync(token);
                    Check(exit.Status != 0, "a shell ran");
                    said.Add($"status {exit.Status?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "none"}, signal {exit.Signal ?? "none"}, "
                        + $"'{Encoding.UTF8.GetString(error.ToArray()).Trim()}'");
                }
                catch (SshException e)
                {
                    said.Add($"{e.GetType().Name}: {FirstLine(e)}");
                }
            }

            return string.Join(" / ", said);
        });

        await Step("proxy command: fails with an error, no crash", async token =>
        {
            SshClientSettings settings = await Settings(Pinned);
            settings = settings with { OpenTransport = SshProxyCommand.Transport("nc " + Host + " " + Port) };
            try
            {
                await Echo(settings, token);
                return "it runs here";
            }
            catch (Exception e) when (e is PlatformNotSupportedException or IOException or SshException or System.ComponentModel.Win32Exception)
            {
                return $"{e.GetType().Name}: {FirstLine(e)}";
            }
        });
    }

    // Each name is tried in a connection of its own, so that "available" means it works here, not that a table says so.
    private async Task AlgorithmsAsync()
    {
        SshAlgorithmPreferences legacy = SshAlgorithms.Legacy(SshRole.Client);
        var kex = SshAlgorithms.Default(SshRole.Client).KeyExchange.Concat(legacy.KeyExchange)
            .Concat(SshAlgorithms.Fips(SshRole.Client).KeyExchange).Distinct(StringComparer.Ordinal).ToList();
        SshAlgorithmPreferences available = SshAlgorithms.Available(legacy);
        _log("offered by this build here (defaults): " + Describe(SshAlgorithms.Available(SshAlgorithms.Default(SshRole.Client))));

        var server = _config["server.algorithms"].Split(',').ToHashSet(StringComparer.Ordinal);
        async Task Matrix(string kind, IEnumerable<string> names, Func<string, SshAlgorithmPreferences> only)
        {
            var works = new List<string>();
            var missing = new List<string>();
            var broken = new List<string>();
            foreach (string name in names)
            {
                if (!SshAlgorithms.IsAvailable(name) || !server.Contains(name))
                {
                    missing.Add(name);
                    continue;
                }

                using var timeout = new CancellationTokenSource(StepTimeout);
                try
                {
                    SshClientSettings settings = await Settings(Pinned);
                    if (kind == "host key")
                    {
                        settings = settings with
                        {
                            HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(_config["fingerprint." + HostKeyOf(name)]),
                        };
                    }

                    await Task.Run(() => Echo(settings with { Algorithms = only(name) }, timeout.Token)).WaitAsync(StepTimeout);
                    works.Add(name);
                }
                catch (Exception e)
                {
                    broken.Add($"{name} ({e.GetType().Name}: {FirstLine(e)})");
                }
            }

            if (broken.Count == 0 && works.Count > 0)
            {
                _passed++;
                _log($"PASS {kind}, each in its own connection: {string.Join(' ', works)}");
            }
            else if (broken.Count == 0)
            {
                _passed++;
                _log($"PASS {kind}: nothing to try");
            }
            else
            {
                _failed++;
                _log($"FAIL {kind}: {string.Join("; ", broken)}; working: {string.Join(' ', works)}");
            }

            _log($"not available {kind}: {(missing.Count == 0 ? "none" : string.Join(' ', missing))}");
        }

        // A cipher that authenticates itself needs no MAC; the others need one, and a MAC is tried under such a cipher.
        string? macCipher = SshAlgorithms.IsAvailable("aes128-ctr") ? "aes128-ctr" : SshAlgorithms.IsAvailable("aes128-cbc") ? "aes128-cbc" : null;
        await Matrix("key exchange", kex, name => legacy with { KeyExchange = [name] });
        await Matrix("host key", legacy.HostKey.Where(n => !n.Contains("cert", StringComparison.Ordinal) && !n.Contains("sk-", StringComparison.Ordinal)),
            name => legacy with { HostKey = [name] });
        await Matrix("cipher", legacy.Ciphers, name => legacy with { Ciphers = [name] });
        if (macCipher is null)
        {
            _log("MACs not tried: no cipher of this build uses one");
        }
        else
        {
            await Matrix("MAC with " + macCipher, legacy.Macs, name => legacy with { Ciphers = [macCipher], Macs = [name] });
        }

        await Matrix("compression", ImmutableArray.Create("zlib@openssh.com", "zlib"), name => legacy with { Compression = [name] });
    }

    // The server holds one host key of each type, and the pin has to be the one of the type that will be asked for.
    private static string HostKeyOf(string algorithm) => algorithm switch
    {
        "ssh-ed25519" => "ed25519",
        "ecdsa-sha2-nistp256" => "ecdsa",
        "ecdsa-sha2-nistp384" => "ecdsa384",
        "ecdsa-sha2-nistp521" => "ecdsa521",
        _ => "rsa",
    };

    private static string Describe(SshAlgorithmPreferences p) =>
        $"kex {string.Join(' ', p.KeyExchange)} | ciphers {string.Join(' ', p.Ciphers)} | MACs {string.Join(' ', p.Macs)}";
}
