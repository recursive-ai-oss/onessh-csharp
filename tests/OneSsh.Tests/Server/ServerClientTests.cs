using System.IO.Pipelines;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

/// <summary>The OneSsh client against the OneSsh server, over TCP and over streams in memory.</summary>
public class ServerClientTests
{
    private const string Secret = "correct horse";

    // One end of a duplex connection made of two pipes.
    private sealed class Duplex(PipeReader input, PipeWriter output) : Stream
    {
        private readonly Stream _input = input.AsStream();
        private readonly Stream _output = output.AsStream();

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public static (Stream Client, Stream Server) Pair()
        {
            var up = new Pipe();
            var down = new Pipe();
            return (new Duplex(down.Reader, up.Writer), new Duplex(up.Reader, down.Writer));
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _input.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _output.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => _output.FlushAsync(cancellationToken);

        public override void Flush() => _output.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _output.Dispose();
                _input.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private static async Task<int> Echo(SshSessionContext session, CancellationToken cancellationToken)
    {
        await session.StandardError.WriteAsync("err"u8.ToArray(), cancellationToken);
        await session.StandardInput.CopyToAsync(session.StandardOutput, cancellationToken);
        return 7;
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task TheClientRunsACommandAndASubsystem(bool overTcp, bool password)
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        CancellationToken token = deadline.Token;
        using var passwords = new SshPasswordList(new() { MemoryKiB = 64, Passes = 1, Parallelism = 1 }).Add("alice", Secret);
        using ISigningKey userKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        using ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        var audit = new Recorder();
        string authorized = "ecdsa-sha2-nistp256 " + Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(userKey.PublicKey).Blob.Span);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = SshAuthenticators.Any(
                SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>(authorized)), passwords),
            Policy = new SshSessionPolicy { AllowExec = true, Subsystems = ["echo"] },
            Exec = Echo,
            Subsystems = System.Collections.Immutable.ImmutableDictionary<string, SshSessionHandler>.Empty.Add("echo", Echo),
            Audit = audit,
        };
        SshClientSettings Client(SshCredential credential, int port) => new()
        {
            Host = "127.0.0.1",
            Port = port,
            UserName = "alice",
            Credentials = [credential],
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(settings.HostKeys[0].PublicKey),
        };
        SshCredential credential = password ? SshCredential.Password(Secret) : SshCredential.Key(userKey);

        SshServerListener? listener = null;
        Task serving = Task.CompletedTask;
        SshConnection connection;
        if (overTcp)
        {
            listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, token);
            connection = await SshConnection.ConnectAsync(Client(credential, listener.LocalEndPoint.Port), token);
        }
        else
        {
            (Stream client, Stream server) = Duplex.Pair();
            serving = SshServer.ServeAsync(server, settings, cancellationToken: token);
            connection = await SshConnection.ConnectAsync(client, Client(credential, 22), token);
        }

        await using (connection)
        {
            byte[] input = RandomNumberGenerator.GetBytes(3_000_000);
            foreach (bool subsystem in (bool[])[false, true])
            {
                await using SshSession session = subsystem
                    ? await connection.OpenSubsystemAsync("echo", token)
                    : await connection.ExecuteAsync("run", token);
                using var output = new MemoryStream();
                using var error = new MemoryStream();
                Task reading = Task.WhenAll(
                    session.StandardOutput.CopyToAsync(output, token), session.StandardError.CopyToAsync(error, token));
                await session.StandardInput.WriteAsync(input, token);
                await session.StandardInput.DisposeAsync();
                await reading;

                Assert.Equal(input, output.ToArray());
                Assert.Equal("err", Encoding.UTF8.GetString(error.ToArray()));
                Assert.Equal(7, (await session.WaitForExitAsync(token)).Status);
            }

            SshResult result = await connection.RunAsync("run", token);
            Assert.Equal(7, result.ExitStatus);
        }

        // Closing the client is not an error on the server.
        await serving.WaitAsync(Servers.Patience);
        if (listener is not null)
        {
            await listener.DisposeAsync();
        }

        Assert.Contains(audit.Events.OfType<SshAuthenticationAudit>(), a => a.Accepted && a.Method == (password ? "password" : "publickey"));
    }

    private sealed class Owned : IDisposable
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Dispose() => Interlocked.Increment(ref _count);
    }

    [Fact]
    public async Task StoppingAndDrainingWaitForTheHandlerOfAConnectionThatHasAlreadyEnded()
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        CancellationToken token = deadline.Token;
        var state = new Owned();
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        using ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = new Answering(_ => ValueTask.FromResult(
                SshAuthenticationResult.Accept(new SshPrincipal("alice") { State = state }))),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = (_, _) =>
            {
                running.SetResult();
                return finish.Task;
            },
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, token);
        Task ended;
        await using (SshConnection connection = await SshConnection.ConnectAsync(
            new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = listener.LocalEndPoint.Port,
                UserName = "alice",
                Credentials = [SshCredential.Password(Secret)],
                HostKeyVerifier = SshHostKeyVerifiers.PublicKey(settings.HostKeys[0].PublicKey),
            },
            token))
        {
            await using SshSession session = await connection.ExecuteAsync("run", token);
            await running.Task.WaitAsync(token);
            ended = listener.TransportsClosed;
        }

        await ended.WaitAsync(token);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => listener.StopAsync(new CancellationToken(canceled: true)));
        Task drained = listener.DrainAsync(CancellationToken.None);
        Task stopped = listener.StopAsync(CancellationToken.None);
        Assert.False(drained.IsCompleted);
        Assert.False(stopped.IsCompleted);
        Assert.Equal(0, state.Count);

        finish.SetResult(0);
        await Task.WhenAll(drained, stopped).WaitAsync(token);
        Assert.Equal(1, state.Count);
        while (listener.ListedConnections > 0)
        {
            await Task.Delay(10, token);
        }
    }

    // Refused by the policy, and by a server with no handler for what the policy grants.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARefusedProgramThrowsTheSameErrorAndTheConnectionGoesOn(bool granted)
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        CancellationToken token = deadline.Token;
        using ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        using var passwords = new SshPasswordList(new() { MemoryKiB = 64, Passes = 1, Parallelism = 1 }).Add("alice", Secret);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(hostKey)],
            Authenticator = passwords,
            Policy = new SshSessionPolicy { AllowExec = granted, AllowShell = granted, Subsystems = ["echo"] },
            Subsystems = System.Collections.Immutable.ImmutableDictionary<string, SshSessionHandler>.Empty.Add("echo", Echo),
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, token);
        await using SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = listener.LocalEndPoint.Port,
            UserName = "alice",
            Credentials = [SshCredential.Password(Secret)],
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(settings.HostKeys[0].PublicKey),
        }, token);

        var command = new SshCommand("run") { Environment = new Dictionary<string, string> { ["LANG"] = "C" } };
        var exec = await Assert.ThrowsAsync<SshRequestRefusedException>(() => connection.ExecuteAsync(command, token));
        Assert.Equal("exec", exec.RequestType);
        var shell = await Assert.ThrowsAsync<SshRequestRefusedException>(() => connection.OpenShellAsync(cancellationToken: token));
        Assert.Equal("shell", shell.RequestType);
        await using SshSession session = await connection.OpenSubsystemAsync("echo", token);
        await session.StandardInput.DisposeAsync();
        Assert.Equal(7, (await session.WaitForExitAsync(token)).Status);
    }

    [Fact]
    public async Task TheClientIsToldItsPasswordIsWrong()
    {
        using var deadline = new CancellationTokenSource(Servers.Patience);
        using var passwords = new SshPasswordList(new() { MemoryKiB = 64, Passes = 1, Parallelism = 1 }).Add("alice", Secret);
        using ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        var settings = new SshServerSettings { HostKeys = [new SshHostKey(hostKey)], Authenticator = passwords };
        (Stream client, Stream server) = Duplex.Pair();
        Task serving = SshServer.ServeAsync(server, settings, cancellationToken: deadline.Token);

        await Assert.ThrowsAsync<SshAuthenticationException>(() => SshConnection.ConnectAsync(
            client,
            new SshClientSettings
            {
                Host = "server",
                UserName = "alice",
                Credentials = [SshCredential.Password("wrong")],
                HostKeyVerifier = SshHostKeyVerifiers.PublicKey(settings.HostKeys[0].PublicKey),
            },
            deadline.Token));
        try
        {
            await serving.WaitAsync(Servers.Patience);
        }
        catch (SshException)
        {
            // A client that gives up may end the connection however it likes.
        }
    }
}
