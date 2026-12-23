using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Tests;
using Xunit;

namespace OneSsh.Tests.Server;

/// <summary>A server engine the test scripts: it records what the server asks of it and reports the events it is given.</summary>
internal sealed class ScriptedServerEngine : IProtocolEngine
{
    private readonly ConcurrentQueue<SshEvent> _events = new();
    private readonly System.Threading.Channels.Channel<string> _log = System.Threading.Channels.Channel.CreateUnbounded<string>();
    private readonly LoopbackStream _transport = new();

    public List<string> Seen { get; } = [];

    public Stream Transport => _transport;

    public SshSessionPolicy? Policy { get; private set; }

    /// <summary>Makes the engine refuse the next acceptance, as a command on a connection that is gone does.</summary>
    public bool RefusesAcceptance { get; set; }

    /// <summary>The peer does not answer a channel close until the test says so.</summary>
    public bool HoldsClose { get; set; }

    /// <summary>The transport goes away.</summary>
    public void Cut() => _transport.Cut();

    public SshEnginePhase Phase { get; private set; }

    public bool IsInputPaused => false;

    public TimeSpan? NextDeadline => null;

    public ReadOnlyMemory<byte> Output => default;

    public async Task RaiseAsync(SshEvent sshEvent)
    {
        _events.Enqueue(sshEvent);

        // Anything arriving makes the runtime look at the events.
        await _transport.WriteAsync(new byte[1]);
    }

    public async Task DataAsync(uint channel, string text)
    {
        var data = new ChannelDataReceived { Channel = channel, Data = Encoding.UTF8.GetBytes(text) };
        await RaiseAsync(data);
    }

    /// <summary>Waits until the server has done this.</summary>
    public async Task ExpectAsync(string entry)
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        while (!Seen.Contains(entry))
        {
            try
            {
                Seen.Add(await _log.Reader.ReadAsync(patience.Token));
            }
            catch (OperationCanceledException)
            {
                Assert.Fail($"expected '{entry}', saw: {string.Join("; ", Seen)}");
            }
        }
    }

    private void Log(string entry) => _log.Writer.TryWrite(entry);

    public void Start(TimeSpan now) => Phase = SshEnginePhase.Authentication;

    public void Receive(ReadOnlySpan<byte> data, TimeSpan now)
    {
    }

    public void ReceiveEndOfStream(TimeSpan now) => Disconnect(SshDisconnectReason.ConnectionLost, "end");

    public void Advance(TimeSpan now)
    {
    }

    public void ConsumeOutput(int count)
    {
    }

    public bool TryReadEvent([NotNullWhen(true)] out SshEvent? sshEvent) => _events.TryDequeue(out sshEvent);

    public void Disconnect(SshDisconnectReason reason, string description)
    {
        if (Phase != SshEnginePhase.Closed)
        {
            Phase = SshEnginePhase.Closed;
            _events.Enqueue(new ConnectionClosed(new SshDisconnectedException(reason, description, byPeer: false)));
            Log("disconnect");
        }
    }

    public void AcceptAuthentication(SshSessionPolicy policy, bool allowAbsentUser)
    {
        if (RefusesAcceptance)
        {
            Log("acceptance refused");
            throw new ObjectDisposedException("engine");
        }

        Policy = policy;
        Phase = SshEnginePhase.Connection;
        _events.Enqueue(new Authenticated("alice"));
        Log("accept");
    }

    public void AcceptPublicKey() => Log("key ok");

    public void AcceptPartialAuthentication(IReadOnlyList<string> remainingMethods) => Log("partial");

    public void RejectAuthentication() => Log("reject");

    public void SendPrompts(string name, string instruction, IReadOnlyList<SshPrompt> prompts) => Log("prompts");

    public void RequirePasswordChange(string prompt) => Log("change");

    public void AcceptChannel(uint channel) => Log($"open {channel}");

    public void RejectChannel(uint channel, SshChannelOpenFailureReason reason, string description) => Log($"refuse open {channel} {reason}");

    public void RejectChannel(uint channel, SshChannelOpenFailureReason reason) => RejectChannel(channel, reason, "");

    public void SendChannelRequest(uint channel, ChannelRequest request, bool wantReply) =>
        Log(request is ExitStatusRequest exit ? $"exit {channel} {exit.Status}" : $"request {channel}");

    public void ReplyToChannelRequest(uint channel, bool success) => Log($"reply {channel} {success}");

    public void ReplyToGlobalRequest(bool success) => Log($"global {success}");

    public int SendData(uint channel, ReadOnlySpan<byte> data, uint? extendedDataType)
    {
        Log($"data {channel} {extendedDataType ?? 0} {Encoding.UTF8.GetString(data)}");
        return data.Length;
    }

    public void ConsumeData(uint channel, int count)
    {
    }

    public void SendEof(uint channel) => Log($"eof {channel}");

    public void CloseChannel(uint channel)
    {
        Log($"close {channel}");
        if (!HoldsClose)
        {
            _events.Enqueue(new ChannelClosed(channel));
        }
    }

    public uint OpenChannel(ChannelOpenData data) => throw new NotSupportedException();

    public void AcceptHostKey() => throw new NotSupportedException();

    public void RejectHostKey(SshHostKeyException error) => throw new NotSupportedException();

    public void ProvideSignature(ReadOnlySpan<byte> signatureBlob) => Log("signature");

    public void FailSignature() => Log("no signature");

    public void ProvidePassword(ReadOnlySpan<byte> password) => throw new NotSupportedException();

    public void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword) => throw new NotSupportedException();

    public void RespondToPrompts(IReadOnlyList<byte[]> responses) => throw new NotSupportedException();

    public void SkipCredential() => throw new NotSupportedException();

    public void Dispose()
    {
    }
}

public class ServerFlowTests
{
    private sealed class Sink : ISshAuditSink
    {
        public ConcurrentQueue<SshAuditEvent> Events { get; } = new();

        public void Record(SshAuditEvent auditEvent) => Events.Enqueue(auditEvent);
    }

    private sealed class AnyPassword(Task? gate = null) : ISshAuthenticator
    {
        public ImmutableArray<string> Methods => ["password"];

        public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            if (gate is not null)
            {
                await gate;
            }

            return SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName));
        }
    }

    private static SshServerSettings Settings(Sink sink, SshSessionHandler exec, ISshAuthenticator? authenticator = null) => new()
    {
        HostKeys = [new SshHostKey(PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true))],
        Authenticator = authenticator ?? new AnyPassword(),
        Policy = new SshSessionPolicy { AllowExec = true, MaxSessions = 2 },
        Exec = exec,
        Audit = sink,
    };

    private static (ScriptedServerEngine Engine, ServerConnection Connection, Task Run) Start(SshServerState state)
    {
        var engine = new ScriptedServerEngine();
        var connection = new ServerConnection(state, state.TryAdmit(out _)!, null);
        Task run = connection.RunAsync(engine, engine.Transport, TestContext.Current.CancellationToken);
        return (engine, connection, run);
    }

    private static async Task SignIn(ScriptedServerEngine engine, string user = "alice")
    {
        await engine.RaiseAsync(new AuthenticationRequested(new SshPasswordAttempt(user, new byte[32], "pw"u8.ToArray(), null)));
        await engine.ExpectAsync("accept");
    }

    private static async Task Exec(ScriptedServerEngine engine, uint channel, string command)
    {
        await engine.RaiseAsync(new ChannelOpenRequested(channel, new SessionOpenData()));
        await engine.ExpectAsync($"open {channel}");
        await engine.RaiseAsync(new ChannelRequestReceived(channel, new ExecRequest(Encoding.UTF8.GetBytes(command)), wantReply: true));
    }

    // Echoes its input to both outputs and leaves with 3; "wait" runs until cancelled; "fail" throws.
    private static SshSessionHandler Handler(TaskCompletionSource? cancelled = null) => async (session, cancellationToken) =>
    {
        switch (session.Command)
        {
            case "wait":
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                }
                finally
                {
                    cancelled?.TrySetResult();
                }

                return 0;
            case "fail":
                throw new InvalidOperationException("secret detail");
            default:
                var buffer = new byte[64];
                int read = await session.StandardInput.ReadAsync(buffer, cancellationToken);

                // Disposing the input or standard error must not end standard output.
                await session.StandardInput.DisposeAsync();
                await session.StandardError.WriteAsync("err"u8.ToArray(), cancellationToken);
                await session.StandardError.DisposeAsync();
                await session.StandardOutput.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                return 3;
        }
    };

    [Fact]
    public async Task ASessionRunsItsHandlerAndReportsTheExitStatus()
    {
        var sink = new Sink();
        var state = new SshServerState(Settings(sink, Handler()));
        (ScriptedServerEngine engine, _, Task run) = Start(state);
        await SignIn(engine);
        await Exec(engine, 0, "echo");
        await engine.ExpectAsync("reply 0 True");
        await engine.DataAsync(0, "hello");
        await engine.ExpectAsync("close 0");

        Assert.Equal(
            ["data 0 1 err", "data 0 0 hello", "exit 0 3", "eof 0", "close 0"],
            engine.Seen.SkipWhile(entry => entry != "reply 0 True").Skip(1));
        engine.Disconnect(SshDisconnectReason.ByApplication, "");
        await engine.Transport.WriteAsync(new byte[1], TestContext.Current.CancellationToken);
        await Ending(run);

        SshSessionAudit[] sessions = [.. sink.Events.OfType<SshSessionAudit>()];
        Assert.Equal([null, 3], sessions.Select(s => s.ExitStatus));
        Assert.All(sessions, s => Assert.Equal("echo", s.Detail));
    }

    // A connection ends with an exception unless this side closed it.
    private static async Task Ending(Task run)
    {
        try
        {
            await run.WaitAsync(TimeSpan.FromSeconds(20));
        }
        catch (SshException)
        {
        }
    }

    [Fact]
    public async Task OneConnectionsFaultOrSlowHandlerLeavesOthersAlone()
    {
        var sink = new Sink();
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var state = new SshServerState(Settings(sink, Handler(cancelled)));
        (ScriptedServerEngine slow, _, _) = Start(state);
        (ScriptedServerEngine faulty, _, _) = Start(state);
        await SignIn(slow, "slow");
        await SignIn(faulty, "faulty");
        await Exec(slow, 0, "wait");
        await slow.ExpectAsync("reply 0 True");
        await Exec(faulty, 0, "fail");
        await faulty.ExpectAsync("exit 0 255");
        await Exec(faulty, 1, "echo");
        await faulty.DataAsync(1, "still here");
        await faulty.ExpectAsync("data 1 0 still here");

        SshSessionAudit failed = sink.Events.OfType<SshSessionAudit>().Single(s => s.ExitStatus == 255);
        Assert.Equal("InvalidOperationException", failed.FailureType);
        Assert.DoesNotContain("secret detail", string.Join(' ', sink.Events));

        // The peer closing the channel cancels the handler.
        Assert.False(cancelled.Task.IsCompleted);
        await slow.RaiseAsync(new ChannelClosed(0));
        await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        Assert.DoesNotContain("exit 0 0", slow.Seen);
    }

    [Fact]
    public async Task LosingTheConnectionCancelsItsHandlers()
    {
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var state = new SshServerState(Settings(new Sink(), Handler(cancelled)));
        (ScriptedServerEngine engine, _, Task run) = Start(state);
        await SignIn(engine);
        await Exec(engine, 0, "wait");
        await engine.ExpectAsync("reply 0 True");
        engine.Disconnect(SshDisconnectReason.ConnectionLost, "gone");
        await engine.Transport.WriteAsync(new byte[1], TestContext.Current.CancellationToken);
        await Ending(run);
        await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task ChannelsAndSessionsOverALimitAreRefused()
    {
        var sink = new Sink();
        var state = new SshServerState(Settings(sink, Handler()) with { ServerLimits = new() { MaxSessionsPerPrincipal = 1 } });
        (ScriptedServerEngine engine, _, _) = Start(state);
        await engine.RaiseAsync(new ChannelOpenRequested(9, new SessionOpenData()));
        await engine.ExpectAsync("refuse open 9 AdministrativelyProhibited");

        await SignIn(engine);
        await engine.RaiseAsync(new ChannelOpenRequested(8, new DirectTcpipOpenData("h", 1, "o", 1)));
        await engine.ExpectAsync("refuse open 8 AdministrativelyProhibited");
        await Exec(engine, 0, "wait");
        await engine.ExpectAsync("reply 0 True");
        await Exec(engine, 1, "wait");
        await engine.ExpectAsync("reply 1 False");
        await engine.RaiseAsync(new ChannelOpenRequested(2, new SessionOpenData()));
        await engine.ExpectAsync("refuse open 2 ResourceShortage");
        await engine.RaiseAsync(new GlobalRequestReceived(new TcpipForwardRequest("", 0), wantReply: true));
        await engine.ExpectAsync("global False");

        Assert.Contains(sink.Events.OfType<SshRefusalAudit>(), r => r is { Subject: "exec", PrincipalName: "alice" });
        Assert.Contains(sink.Events.OfType<SshRefusalAudit>(), r => r.Subject == "channel direct-tcpip");
    }

    // With no reply to send, only the close tells the client.
    [Fact]
    public async Task ACommandRefusedOverALimitWithNoReplyAskedClosesTheChannel()
    {
        var state = new SshServerState(Settings(new Sink(), Handler()) with { ServerLimits = new() { MaxSessionsPerPrincipal = 1 } });
        (ScriptedServerEngine first, _, _) = Start(state);
        await SignIn(first);
        await Exec(first, 0, "wait");
        await first.ExpectAsync("reply 0 True");

        // The principal's one session runs on the other connection.
        (ScriptedServerEngine second, _, _) = Start(state);
        await SignIn(second);
        await second.RaiseAsync(new ChannelOpenRequested(3, new SessionOpenData()));
        await second.ExpectAsync("open 3");
        await second.RaiseAsync(new ChannelRequestReceived(3, new ExecRequest("wait"u8.ToArray()), wantReply: false));
        await second.ExpectAsync("close 3");
    }

    [Fact]
    public async Task WhatTheCoreRefusesByItselfIsAudited()
    {
        var sink = new Sink();
        (ScriptedServerEngine engine, _, _) = Start(new SshServerState(Settings(sink, Handler())));
        await engine.RaiseAsync(new AuthenticationAttemptRefused("alice", "publickey", "the signature does not verify", "SHA256:x"));
        await SignIn(engine);
        await engine.RaiseAsync(new PolicyRefused("direct-tcpip", null, "db:5432"));
        await engine.RaiseAsync(new GlobalRequestReceived(new HostKeysProveRequest([]), wantReply: true));
        await engine.ExpectAsync("global False");

        Assert.Contains(sink.Events.OfType<SshAuthenticationAudit>(), a => a is { Accepted: false, Refusal: "the signature does not verify" });
        Assert.Contains(sink.Events.OfType<SshRefusalAudit>(), r => r is { Subject: "direct-tcpip", Target: "db:5432", PrincipalName: "alice" });
    }

    [Fact]
    public async Task DrainingWaitsForTheRunningSessionAndThenDisconnects()
    {
        var state = new SshServerState(Settings(new Sink(), Handler()));
        (ScriptedServerEngine busy, ServerConnection connection, Task run) = Start(state);
        await SignIn(busy);
        await Exec(busy, 0, "echo");
        await busy.ExpectAsync("reply 0 True");

        connection.Drain();
        await busy.RaiseAsync(new ChannelOpenRequested(1, new SessionOpenData()));
        await busy.ExpectAsync("refuse open 1 AdministrativelyProhibited");
        Assert.DoesNotContain("disconnect", busy.Seen);

        await busy.DataAsync(0, "last");
        await busy.ExpectAsync("disconnect");
        Assert.Contains("exit 0 3", busy.Seen);
        await run.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        await connection.Handlers.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        (ScriptedServerEngine idle, ServerConnection other, Task idleRun) = Start(state);
        await SignIn(idle);
        other.Drain();
        await idle.ExpectAsync("disconnect");
        await idleRun.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task DrainingWaitsForTheClientToCloseTheChannelOfAnEndedProgram()
    {
        (ScriptedServerEngine engine, ServerConnection connection, Task run) = Start(new SshServerState(Settings(new Sink(), Handler())));
        engine.HoldsClose = true;
        await SignIn(engine);
        await Exec(engine, 0, "echo");
        await engine.ExpectAsync("reply 0 True");
        await engine.DataAsync(0, "last");
        await engine.ExpectAsync("close 0");
        await connection.Handlers.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        connection.Drain();
        await engine.RaiseAsync(new GlobalRequestReceived(new HostKeysProveRequest([]), wantReply: true));
        await engine.ExpectAsync("global False");
        Assert.DoesNotContain("disconnect", engine.Seen);

        await engine.RaiseAsync(new ChannelClosed(0));
        await engine.ExpectAsync("disconnect");
        await run.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task TheGraceTimeEndsAnAuthenticationThatHangs()
    {
        var sink = new Sink();
        var never = new TaskCompletionSource();
        var state = new SshServerState(Settings(sink, Handler(), new AnyPassword(never.Task)) with
        {
            Limits = SshLimits.Default with { AuthenticationTimeout = TimeSpan.FromMilliseconds(200) },
        });
        (ScriptedServerEngine engine, _, Task run) = Start(state);
        await engine.RaiseAsync(new AuthenticationRequested(new SshPasswordAttempt("alice", new byte[32], "pw"u8.ToArray(), null)));
        await engine.ExpectAsync("disconnect");
        await Ending(run);
        Assert.Contains(sink.Events.OfType<SshRefusalAudit>(), r => r.Reason.Contains("grace time", StringComparison.Ordinal));
        Assert.DoesNotContain("accept", engine.Seen);
    }
}
