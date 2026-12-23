using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Gssapi;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Tests;

namespace OneSsh.Tests;

/// <summary>Kerberos logins against a real KDC, between this library's two ends and against OpenSSH.</summary>
public sealed class KerberosTests(KerberosRealm realm) : IClassFixture<KerberosRealm>, ISshAuditSink, IDisposable
{
    private readonly List<SshAuditEvent> _audit = [];
    private readonly ISigningKey _hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);

    private static string User => KerberosRealm.User;

    void ISshAuditSink.Record(SshAuditEvent auditEvent)
    {
        lock (_audit)
        {
            _audit.Add(auditEvent);
        }
    }

    public void Dispose() => _hostKey.Dispose();

    private Task<SshServerListener> Listen(ISshAuthenticator? authenticator = null, TimeSpan? grace = null) =>
        SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
        {
            HostKeys = [new SshHostKey(_hostKey)],
            Authenticator = authenticator ?? SshAuthenticators.Kerberos(KerberosRealm.Name),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = async (session, cancellationToken) =>
            {
                await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(session.Principal.Name), cancellationToken);
                return 0;
            },
            Limits = grace is { } time ? SshLimits.Default with { AuthenticationTimeout = time } : SshLimits.Default,
            Audit = this,
        });

    private static SshClientSettings Settings(SshServerListener listener, SshGssapiCredential? credential = null, string? user = null) => new()
    {
        Host = "localhost",
        Port = ((IPEndPoint)listener.LocalEndPoint).Port,
        UserName = user ?? User,
        Credentials = [credential ?? new SshGssapiCredential()],
        HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
    };

    private static async Task<string> WhoAmI(SshClientSettings settings)
    {
        await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(TimeSpan.FromSeconds(60));
        return (await connection.RunAsync("who")).EnsureSuccess().StandardOutput;
    }

    private static async Task<SshAuthenticationException> Refused(SshClientSettings settings) =>
        await Assert.ThrowsAsync<SshAuthenticationException>(() => WhoAmI(settings));

    private string Refusals()
    {
        lock (_audit)
        {
            return string.Join(';', _audit.OfType<SshAuthenticationAudit>().Where(a => !a.Accepted && a.Method != "none").Select(a => a.Refusal ?? a.Method));
        }
    }

    [Fact]
    public async Task ATicketLogsIn()
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        Assert.Equal(User, await WhoAmI(Settings(listener)));
    }

    [Fact]
    public async Task WithoutATicketTheErrorSaysSo()
    {
        realm.SkipUnlessThere();
        realm.Logout();
        await using SshServerListener listener = await Listen();
        SshAuthenticationException error = await Refused(Settings(listener));
        Assert.Contains("no Kerberos ticket", error.Message, StringComparison.Ordinal);
        Assert.Equal(["gssapi-with-mic"], error.MethodsTried);
    }

    [Fact]
    public async Task AnExpiredTicketDoesNotLogIn()
    {
        realm.SkipUnlessThere();
        realm.Login("1s");
        await Task.Delay(TimeSpan.FromSeconds(3));
        await using SshServerListener listener = await Listen();
        Assert.Contains("Kerberos was not used", (await Refused(Settings(listener))).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("host/nowhere.invalid")]
    [InlineData("host/localhost@ELSEWHERE.TEST")]
    public async Task AServiceTheRealmDoesNotKnowIsPassedOver(string target)
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        SshAuthenticationException error = await Refused(Settings(listener, new SshGssapiCredential { TargetName = target }));
        Assert.Contains("Kerberos was not used", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnAddressIsNotMadeIntoAName()
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        SshAuthenticationException error = await Refused(Settings(listener) with { Host = "127.0.0.1" });
        Assert.Contains("host name", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task APrincipalOfAnotherRealmIsRefused()
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen(SshAuthenticators.Kerberos("ELSEWHERE.TEST"));
        await Refused(Settings(listener));
        Assert.Contains("gssapi-with-mic", Refusals(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task APrincipalIsOnlyItsOwnUserUnlessTheApplicationSaysSo()
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using (SshServerListener listener = await Listen())
        {
            await Refused(Settings(listener, user: "someone-else"));
        }

        string? seen = null;
        await using SshServerListener mapped = await Listen(SshAuthenticators.Kerberos((attempt, _) =>
        {
            seen = attempt.PrincipalName;
            return ValueTask.FromResult(attempt.UserName == "deploy" ? new SshPrincipal("deployer") : null);
        }));
        Assert.Equal("deployer", await WhoAmI(Settings(mapped, user: "deploy")));
        Assert.Equal($"{User}@{KerberosRealm.Name}", seen);
        await Refused(Settings(mapped));
    }

    [Fact]
    public async Task DelegationAsksForAForwardedTicketOnlyWhenTold()
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();

        // The forwarded ticket-granting ticket is a second ticket the client has to ask the KDC for.
        int Forwarded() => realm.Log.Split('\n').Count(
            line => line.Contains("TGS_REQ", StringComparison.Ordinal) && line.Contains($"for krbtgt/{KerberosRealm.Name}", StringComparison.Ordinal));
        int before = Forwarded();
        await WhoAmI(Settings(listener));
        Assert.Equal(before, Forwarded());
        await WhoAmI(Settings(listener, new SshGssapiCredential { DelegateCredentials = true }));
        await Until(() => Forwarded() > before);
    }

    [Theory]
    [InlineData(false, "")]
    [InlineData(true, "the MIC does not verify")]
    public async Task AChangedMicNeverLogsIn(bool change, string refusal)
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        using var client = new HonestClient(data => data, mic =>
        {
            mic[^1] ^= (byte)(change ? 1 : 0);
            return mic;
        });
        string outcome = await Scripted(listener, client.Step);
        Assert.Equal(change, outcome != "authenticated");
        if (change)
        {
            await Until(() => Audited(refusal));
        }

        Assert.Equal(refusal, Refusals().Replace("gssapi-with-mic", "", StringComparison.Ordinal).Trim(';'));
    }

    [Fact]
    public async Task AMicOverAnotherSessionNeverLogsIn()
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        using var client = new HonestClient(
            data =>
            {
                data[4] ^= 1;
                return data;
            },
            mic => mic);
        Assert.NotEqual("authenticated", await Scripted(listener, client.Step));
        // The server answers first and records the refusal after.
        await Until(() => Audited("the MIC does not verify"));
    }

    [Fact]
    public async Task AnotherMechanismsTokenIsRefused()
    {
        realm.SkipUnlessThere();
        await using SshServerListener listener = await Listen();
        string outcome = await Scripted(listener, (_, engine) =>
            engine.ProvideGssapiToken("NTLMSSP\0\u0001"u8, complete: false, default));
        Assert.NotEqual("authenticated", outcome);
        // The server answers first and records the refusal after.
        await Until(() => Audited("not a Kerberos token"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task AStalledExchangeEndsWithTheGraceTime(int steps)
    {
        const string Expired = "the grace time for authentication expired";
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen(grace: TimeSpan.FromSeconds(3));
        using var client = new HonestClient(data => data, mic => mic);
        int left = steps;

        // The client's engine reads nothing while a step is unanswered, so the end is seen from the server.
        string outcome = await Scripted(
            listener,
            (question, engine) =>
            {
                if (left-- > 0)
                {
                    client.Step(question, engine);
                }
            },
            () => Audited(Expired));
        Assert.Equal("stalled", outcome);
    }

    private bool Audited(string text)
    {
        lock (_audit)
        {
            return _audit.Any(e => e.ToString()!.Contains(text, StringComparison.Ordinal));
        }
    }

    [Theory]
    [InlineData("GSSAPIAuthentication yes", true)]
    [InlineData("GSSAPIAuthentication yes\nPreferredAuthentications publickey,gssapi-with-mic", true)]
    [InlineData("GSSAPIAuthentication yes\nPreferredAuthentications publickey", false)]
    [InlineData("GSSAPIAuthentication no", false)]
    [InlineData("", false)]
    public async Task SshConfigTurnsItOn(string lines, bool used)
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        string home = Directory.CreateTempSubdirectory("onessh-gss-").FullName;
        try
        {
            string ssh = Directory.CreateDirectory(Path.Combine(home, ".ssh")).FullName;
            string config = Path.Combine(ssh, "config");
            File.WriteAllText(config, lines + "\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(config, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var environment = new SshEnvironment(name => name == "HOME" ? home : null, systemDirectory: Path.Combine(home, "etc"));
            var destination = new SshDestination(User, "localhost", ((IPEndPoint)listener.LocalEndPoint).Port);
            SshClientSettings settings = await environment.SettingsAsync(
                await environment.ResolveAsync(destination, null, default), [], default);
            Assert.Equal(used, settings.Credentials.OfType<SshGssapiCredential>().Any());
            if (used)
            {
                Assert.Equal(User, await WhoAmI(settings with { HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure() }));
            }
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Theory]
    [InlineData("no")]
    [InlineData("yes")]
    public async Task OpenSshClientLogsInToOurServer(string delegation)
    {
        realm.SkipUnlessThere();
        realm.Login();
        await using SshServerListener listener = await Listen();
        int port = ((IPEndPoint)listener.LocalEndPoint).Port;
        var start = new ProcessStartInfo(Path.Combine(KerberosRealm.OpenSsh, "bin", "ssh"),
        [
            "-v", "-F", "none", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentityAgent=none", "-o", "IdentityFile=none", "-o", "GSSAPIAuthentication=yes",
            "-o", $"GSSAPIDelegateCredentials={delegation}", "-o", "PreferredAuthentications=gssapi-with-mic",
            "-p", $"{port}", $"{User}@localhost", "who",
        ])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
        };
        foreach ((string name, string value) in realm.Variables)
        {
            start.Environment[name] = value;
        }

        using Process process = Process.Start(start)!;
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> log = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        Assert.True(process.ExitCode == 0, await log);
        Assert.Equal(User, await output);
        Assert.Contains("using \"gssapi-with-mic\"", await log, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OurClientLogsInToSshd(bool delegation)
    {
        realm.SkipUnlessThere();
        realm.Login();

        // StrictAcceptorCheck would ask for the machine's own name, which the realm has no key for.
        await using SshdFixture sshd = await SshdFixture.StartAsync(
            "LogLevel DEBUG3\nGSSAPIAuthentication yes\nGSSAPIStrictAcceptorCheck no\nPubkeyAuthentication no",
            Path.Combine(KerberosRealm.OpenSsh), realm.Variables);
        await using SshConnection connection = await sshd.ConnectAsync(change: settings => settings with
        {
            Host = "localhost",
            Credentials = [new SshGssapiCredential { DelegateCredentials = delegation }],
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
        });

        // sshd keeps a delegated ticket in a file of its own and names it to the session.
        string cache = (await connection.RunAsync("echo \"$KRB5CCNAME\"")).EnsureSuccess().StandardOutput.Trim();
        Assert.Contains("Accepted gssapi-with-mic", sshd.Log, StringComparison.Ordinal);
        Assert.Equal(delegation, cache.Contains("krb5cc", StringComparison.Ordinal));
        if (delegation)
        {
            // The fixture kills sshd before it can remove the file.
            File.Delete(cache.Replace("FILE:", "", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task WithoutATicketTheNextCredentialLogsInToSshd()
    {
        realm.SkipUnlessThere();
        realm.Logout();
        await using SshdFixture sshd = await SshdFixture.StartAsync(
            "GSSAPIAuthentication yes\nGSSAPIStrictAcceptorCheck no", KerberosRealm.OpenSsh, realm.Variables);
        await using SshConnection connection = await sshd.ConnectAsync(change: settings => settings with
        {
            Host = "localhost",
            Credentials = [new SshGssapiCredential(), .. settings.Credentials],
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
        });
        (await connection.RunAsync("true")).EnsureSuccess();
        Assert.Contains("Accepted publickey", sshd.Log, StringComparison.Ordinal);
    }

    private static async Task Until(Func<bool> condition)
    {
        for (int attempt = 0; !condition(); attempt++)
        {
            Assert.True(attempt < 400, "timed out");
            await Task.Delay(50);
        }
    }

    // A client whose GSS-API step is the test's to get wrong.
    private static async Task<string> Scripted(
        SshServerListener listener, Action<GssapiTokenRequired, SshEngine> step, Func<bool>? stalled = null)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(listener.LocalEndPoint);
        using SshEngine engine = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = User,
            Credentials = [new SshGssapiCredential()],
            Algorithms = SshAlgorithms.Default(SshRole.Client),
        });
        var handler = new Script(engine, step);
        await using var driver = new SshDriver(engine, new NetworkStream(socket, ownsSocket: true), handler, TimeProvider.System);
        Task running = driver.RunAsync(CancellationToken.None);
        if (stalled is not null)
        {
            await Until(stalled);
            handler.Outcome.TrySetResult("stalled");
        }

        string outcome = await handler.Outcome.Task.WaitAsync(TimeSpan.FromSeconds(60));
        driver.Disconnect();
        await running.ContinueWith(static t => _ = t.Exception, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(30));
        return outcome;
    }

    // A client that does the exchange properly, but for what the test changes in the MIC or what it covers.
    private sealed class HonestClient(Func<byte[], byte[]> covered, Func<byte[], byte[]> sent) : IDisposable
    {
        private Kerberos.Initiator? _context;

        public void Step(GssapiTokenRequired question, SshEngine engine)
        {
            _context ??= new Kerberos.Initiator("host/localhost", delegateCredentials: false);
            byte[] token = _context.Initiate(question.InputToken.Span, out bool complete, out _)!;
            byte[]? mic = complete ? sent(_context.Sign(covered(question.AuthenticationData.ToArray()))) : null;
            engine.ProvideGssapiToken(token, complete, mic);
        }

        public void Dispose() => _context?.Dispose();
    }

    private sealed class Script(SshEngine engine, Action<GssapiTokenRequired, SshEngine> step) : ISshEventHandler
    {
        public TaskCompletionSource<string> Outcome { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ValueTask HandleAsync(SshEvent sshEvent, SshDriver driver, CancellationToken cancellationToken)
        {
            switch (sshEvent)
            {
                case HostKeyVerificationRequired:
                    driver.Answer(_ => engine.AcceptHostKey());
                    break;
                case GssapiTokenRequired question:
                    driver.Answer(_ => step(question, engine));
                    break;
                case Authenticated:
                    Outcome.TrySetResult("authenticated");
                    break;
                case ConnectionClosed closed:
                    Outcome.TrySetResult(closed.Error.Message);
                    break;
            }

            return ValueTask.CompletedTask;
        }
    }
}
