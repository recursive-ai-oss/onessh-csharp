using System;
using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Tests;
using Xunit;

namespace OneSsh.Tests.Server;

internal sealed class Recorder : ISshAuditSink
{
    public ConcurrentQueue<SshAuditEvent> Events { get; } = new();

    public void Record(SshAuditEvent auditEvent) => Events.Enqueue(auditEvent);

    public bool Refused(string reason) => Events.OfType<SshRefusalAudit>().Any(r => r.Reason.Contains(reason, StringComparison.Ordinal));
}

internal sealed class Answering(Func<SshAuthenticationAttempt, ValueTask<SshAuthenticationResult>> answer) : ISshAuthenticator
{
    public ImmutableArray<string> Methods => ["password", "publickey"];

    public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken) =>
        answer(attempt);
}

internal static class Servers
{
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    public static SshServerSettings Settings(Recorder sink, ISshAuthenticator? authenticator = null, SshSessionHandler? exec = null) => new()
    {
        HostKeys = [new SshHostKey(PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true))],
        Authenticator = authenticator ?? new Answering(a => ValueTask.FromResult(SshAuthenticationResult.Accept(new SshPrincipal(a.UserName)))),
        Policy = new SshSessionPolicy { AllowExec = true },
        Exec = exec ?? ((_, _) => Task.FromResult(0)),
        Audit = sink,
    };

    public static (ScriptedServerEngine Engine, ServerConnection Connection, Task Run) Start(SshServerSettings settings)
    {
        var state = new SshServerState(settings);
        var engine = new ScriptedServerEngine();
        var connection = new ServerConnection(state, state.TryAdmit(out _)!, null);
        return (engine, connection, connection.RunAsync(engine, engine.Transport, TestContext.Current.CancellationToken));
    }

    public static Task Password(ScriptedServerEngine engine) =>
        engine.RaiseAsync(new AuthenticationRequested(new SshPasswordAttempt("alice", new byte[32], "pw"u8.ToArray(), null)));

    public static Task PublicKey(ScriptedServerEngine engine, bool signed) =>
        engine.RaiseAsync(new AuthenticationRequested(
            new SshPublicKeyAttempt("alice", new byte[32], Fixtures.Key("user"), null, "ssh-ed25519", signed)));

    public static async Task Exec(ScriptedServerEngine engine)
    {
        await engine.RaiseAsync(new ChannelOpenRequested(0, new SessionOpenData()));
        await engine.ExpectAsync("open 0");
        await engine.RaiseAsync(new ChannelRequestReceived(0, new ExecRequest("run"u8.ToArray()), wantReply: true));
        await engine.ExpectAsync("reply 0 True");
    }

    // A connection this side did not close ends with an exception.
    public static async Task Ended(Task run)
    {
        try
        {
            await run.WaitAsync(Patience);
        }
        catch (SshException)
        {
        }
    }
}

public class ServerOwnershipTests
{
    private sealed class Owned(bool throws = false) : IDisposable
    {
        private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public Task Disposed => _disposed.Task.WaitAsync(Servers.Patience);

        public void Dispose()
        {
            Interlocked.Increment(ref _count);
            _disposed.TrySetResult();
            if (throws)
            {
                throw new InvalidOperationException("top secret");
            }
        }

        public override string ToString() => "top secret";
    }

    private sealed class OwnedAsync : IAsyncDisposable, IDisposable
    {
        public int Asynchronous { get; private set; }

        public int Synchronous { get; private set; }

        public ValueTask DisposeAsync()
        {
            Asynchronous++;
            return default;
        }

        public void Dispose() => Synchronous++;
    }

    private static SshAuthenticationResult Accept(object state) =>
        SshAuthenticationResult.Accept(new SshPrincipal("alice") { State = state });

    private static Answering Returning(object state) => new(_ => ValueTask.FromResult(Accept(state)));

    [Fact]
    public async Task TheStateReachesTheHandlerAndNothingThatIsLogged()
    {
        var sink = new Recorder();
        var state = new Owned();
        var seen = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        SshSessionHandler exec = (session, _) =>
        {
            seen.SetResult(session.Principal.State);
            return Task.FromResult(0);
        };
        (ScriptedServerEngine engine, ServerConnection connection, Task run) = Servers.Start(Servers.Settings(sink, Returning(state), exec));
        await Servers.Password(engine);
        await engine.ExpectAsync("accept");
        await Servers.Exec(engine);
        Assert.Same(state, await seen.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken));
        await engine.ExpectAsync("close 0");
        Assert.Equal(0, state.Count);

        engine.Cut();
        await Servers.Ended(run);
        await connection.Released.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);

        Assert.Equal(1, state.Count);
        Assert.DoesNotContain("top secret", new SshPrincipal("alice") { State = state }.ToString());
        Assert.NotEmpty(sink.Events.OfType<SshPolicyAudit>());
        Assert.All(sink.Events.OfType<SshPolicyAudit>(), e => Assert.Null(e.Principal.State));
        Assert.All(sink.Events.OfType<SshSessionAudit>(), e => Assert.Null(e.Principal.State));
        Assert.DoesNotContain("top secret", string.Join(' ', sink.Events));
    }

    [Fact]
    public async Task TheStateOutlivesTheConnectionUntilAHandlerThatIgnoresCancellationReturns()
    {
        var state = new OwnedAsync();
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        SshSessionHandler exec = (_, _) =>
        {
            running.SetResult();
            return finish.Task;
        };
        (ScriptedServerEngine engine, ServerConnection connection, Task run) =
            Servers.Start(Servers.Settings(new Recorder(), Returning(state), exec));
        await Servers.Password(engine);
        await engine.ExpectAsync("accept");
        await Servers.Exec(engine);
        await running.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);

        engine.Cut();
        await Servers.Ended(run);
        Assert.False(connection.Released.IsCompleted);
        Assert.Equal(0, state.Asynchronous);

        finish.SetResult(0);
        await connection.Released.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        Assert.Equal((1, 0), (state.Asynchronous, state.Synchronous));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatAKeyQueryReturnedIsDisposedOnce(bool sameObject)
    {
        var query = new Owned(throws: true);
        Owned signed = sameObject ? query : new Owned();
        var authenticator = new Answering(a => ValueTask.FromResult(Accept(a is SshPublicKeyAttempt { IsSignatureVerified: false } ? query : signed)));
        (ScriptedServerEngine engine, ServerConnection connection, Task run) = Servers.Start(Servers.Settings(new Recorder(), authenticator));
        await Servers.PublicKey(engine, signed: false);
        await engine.ExpectAsync("key ok");
        Assert.Equal(0, query.Count);
        await Servers.PublicKey(engine, signed: true);
        await engine.ExpectAsync("accept");

        if (!sameObject)
        {
            await query.Disposed;
            Assert.Equal(0, signed.Count);
        }

        engine.Cut();
        await Servers.Ended(run);
        await connection.Released.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        Assert.Equal((1, 1), (query.Count, signed.Count));
    }

    [Theory]
    [InlineData("query")]
    [InlineData("authorization throws")]
    [InlineData("engine refuses")]
    public async Task AStateThatNeverComesIntoUseIsDisposed(string why)
    {
        var state = new Owned();
        SshServerSettings settings = Servers.Settings(new Recorder(), Returning(state));
        if (why == "authorization throws")
        {
            settings = settings with { Authorize = (_, _) => throw new InvalidOperationException() };
        }

        (ScriptedServerEngine engine, ServerConnection connection, Task run) = Servers.Start(settings);
        engine.RefusesAcceptance = why == "engine refuses";
        if (why == "query")
        {
            await Servers.PublicKey(engine, signed: false);
            await engine.ExpectAsync("key ok");
        }
        else
        {
            await Servers.Password(engine);
            await engine.ExpectAsync(why == "engine refuses" ? "acceptance refused" : "disconnect");
        }

        engine.Cut();
        await Servers.Ended(run);
        await connection.Released.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        Assert.Equal(1, state.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnAnswerThatComesTooLateIsDisposed(bool graceExpires)
    {
        var state = new Owned();
        var asked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var answer = new TaskCompletionSource<SshAuthenticationResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var authenticator = new Answering(_ =>
        {
            asked.SetResult();
            return new ValueTask<SshAuthenticationResult>(answer.Task);
        });
        SshServerSettings settings = Servers.Settings(new Recorder(), authenticator);
        if (graceExpires)
        {
            settings = settings with { Limits = SshLimits.Default with { AuthenticationTimeout = TimeSpan.FromMilliseconds(200) } };
        }

        using var stop = new CancellationTokenSource();
        var server = new SshServerState(settings);
        var engine = new ScriptedServerEngine();
        var connection = new ServerConnection(server, server.TryAdmit(out _)!, null);
        Task run = connection.RunAsync(engine, engine.Transport, stop.Token);
        await Servers.Password(engine);
        await asked.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        if (!graceExpires)
        {
            await stop.CancelAsync();
        }

        try
        {
            await Servers.Ended(run);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }

        await connection.Released.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        Assert.Equal(0, state.Count);
        answer.SetResult(Accept(state));
        await state.Disposed;
        Assert.Equal(1, state.Count);
    }
}
