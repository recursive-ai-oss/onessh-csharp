using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;
using Xunit;

namespace OneSsh.Tests.Server;

// What a handler reads from standard input when the client ends it, closes the channel, or is cut off.
public class ServerInputEndTests
{
    // A handler the test reads for: it never returns on its own and ignores its token.
    private static async Task<(ScriptedServerEngine Engine, Stream Input, CancellationToken Token, Task Run)> Session()
    {
        var started = new TaskCompletionSource<(Stream, CancellationToken)>(TaskCreationOptions.RunContinuationsAsynchronously);
        SshSessionHandler exec = async (session, token) =>
        {
            started.SetResult((session.StandardInput, token));
            await Task.Delay(Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken);
            return 0;
        };
        (ScriptedServerEngine engine, _, Task run) = Servers.Start(Servers.Settings(new Recorder(), exec: exec));
        await Servers.Password(engine);
        await engine.ExpectAsync("accept");
        await Servers.Exec(engine);
        (Stream input, CancellationToken token) = await started.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
        return (engine, input, token, run);
    }

    private static Task<int> Read(Stream input, byte[] buffer, CancellationToken token = default) =>
        input.ReadAsync(buffer, token).AsTask().WaitAsync(Servers.Patience, CancellationToken.None);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALostConnectionIsNeverEndOfFile(bool transportThrows)
    {
        (ScriptedServerEngine engine, Stream input, _, Task run) = await Session();
        var buffer = new byte[16];
        await engine.DataAsync(0, "ab");
        Assert.Equal(2, await Read(input, buffer));
        Task<int> pending = Read(input, buffer);
        Assert.False(pending.IsCompleted);

        if (transportThrows)
        {
            ((RecursiveAI.OneSsh.Tests.LoopbackStream)engine.Transport).ReadError = new IOException("reset");
        }

        engine.Cut();

        await Assert.ThrowsAsync<SshDisconnectedException>(() => pending);
        await Servers.Ended(run);
        await Assert.ThrowsAsync<SshDisconnectedException>(() => Read(input, buffer));
        await Assert.ThrowsAsync<SshDisconnectedException>(() => Read(input, buffer));
    }

    [Fact]
    public async Task AReadGivenTheHandlersTokenIsCancelledByALostConnection()
    {
        (ScriptedServerEngine engine, Stream input, CancellationToken token, Task run) = await Session();
        var buffer = new byte[16];
        Task<int> pending = Read(input, buffer, token);

        engine.Cut();
        await Servers.Ended(run);

        Exception e = await Assert.ThrowsAnyAsync<Exception>(() => pending);
        Assert.True(e is OperationCanceledException or SshDisconnectedException, e.GetType().Name);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Read(input, buffer, token));
    }

    [Fact]
    public async Task EndOfFileFromTheClientStaysEndOfFile()
    {
        (ScriptedServerEngine engine, Stream input, _, Task run) = await Session();
        var buffer = new byte[16];
        await engine.DataAsync(0, "ab");
        await engine.RaiseAsync(new ChannelEofReceived(0));
        Assert.Equal(2, await Read(input, buffer));
        Assert.Equal(0, await Read(input, buffer));

        engine.Cut();
        await Servers.Ended(run);
        Assert.Equal(0, await Read(input, buffer));
    }

    [Fact]
    public async Task AChannelClosedWithoutEndOfFileEndsTheInputAndCancels()
    {
        (ScriptedServerEngine engine, Stream input, CancellationToken token, _) = await Session();
        var buffer = new byte[16];
        Task<int> pending = Read(input, buffer);
        await engine.DataAsync(0, "ab");
        Assert.Equal(2, await pending);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using CancellationTokenRegistration registration = token.Register(cancelled.SetResult);

        await engine.RaiseAsync(new ChannelClosed(0));

        Assert.Equal(0, await Read(input, buffer));
        await cancelled.Task.WaitAsync(Servers.Patience, TestContext.Current.CancellationToken);
    }
}
