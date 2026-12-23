using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>For tests that change the process environment, so they run alone.</summary>
[CollectionDefinition(nameof(ProcessEnvironment), DisableParallelization = true)]
public sealed class ProcessEnvironment;

/// <summary>The client's public API against a local OpenSSH server.</summary>
[Collection(nameof(ProcessEnvironment))]
public class ClientOpenSshTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    [Fact]
    public async Task AKeyFileLogsInAndRunsACommandUnderStrictHostKeyChecking()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        using ISigningKey key = SshKeyFile.Read(await File.ReadAllBytesAsync(sshd.UserKey));
        var settings = new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = sshd.Port,
            UserName = Environment.UserName,
            Credentials = [SshCredential.Key(key)],
            HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(sshd.KnownHosts),
        };

        await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
        await using SshSession session = await connection.ExecuteAsync("echo out; echo err >&2; exit 3").WaitAsync(Patience);
        using var output = new MemoryStream();
        using var error = new MemoryStream();
        await Task.WhenAll(session.StandardOutput.CopyToAsync(output), session.StandardError.CopyToAsync(error)).WaitAsync(Patience);
        SshExit exit = await session.WaitForExitAsync().WaitAsync(Patience);

        Assert.Equal("out\n", Encoding.UTF8.GetString(output.ToArray()));
        Assert.Equal("err\n", Encoding.UTF8.GetString(error.ToArray()));
        Assert.Equal(new SshExit(3, null), exit);
        Assert.Contains("Accepted publickey", sshd.Log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheOneLineCallUsesTheDefaultKeyAndKnownHostsOfTheHome()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string? home = Environment.GetEnvironmentVariable("HOME");
        try
        {
            Environment.SetEnvironmentVariable("HOME", sshd.Home);

            SshResult result = await Ssh.RunAsync($"ssh://{Environment.UserName}@127.0.0.1:{sshd.Port}", "printf hello").WaitAsync(Patience);

            Assert.Equal("hello", result.EnsureSuccess().StandardOutput);
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", home);
        }
    }

    private static byte[] Binary(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    private static async Task<byte[]> ReadAll(Stream stream)
    {
        using var all = new MemoryStream();
        await stream.CopyToAsync(all);
        return all.ToArray();
    }

    private static async Task WriteAndClose(Stream stream, byte[] data, int slice)
    {
        for (int at = 0; at < data.Length; at += slice)
        {
            await stream.WriteAsync(data.AsMemory(at, Math.Min(slice, data.Length - at)));
        }

        await stream.DisposeAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASubsystemChannelCarriesBinaryDataBothWays(bool overPipes)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("Subsystem echo /bin/cat");
        await using SshConnection connection = await sshd.ConnectAsync(overPipes);
        await using SshSession session = await connection.OpenSubsystemAsync("echo").WaitAsync(Patience);

        // Request and answer, as a file transfer protocol does, with nothing closing in between.
        for (int i = 1; i <= 200; i++)
        {
            byte[] request = Binary(i * 37, i);
            await session.StandardInput.WriteAsync(request).AsTask().WaitAsync(Patience);
            var answer = new byte[request.Length];
            await session.StandardOutput.ReadExactlyAsync(answer).AsTask().WaitAsync(Patience);
            Assert.Equal(request, answer);
        }

        // Then both directions flat out at once.
        byte[] data = Binary(8 << 20, 1);
        Task<byte[]> output = ReadAll(session.StandardOutput);
        await WriteAndClose(session.StandardInput, data, 100_000).WaitAsync(Patience);

        Assert.Equal(data, await output.WaitAsync(Patience));
        Assert.Equal(new SshExit(0, null), await session.WaitForExitAsync().WaitAsync(Patience));
        var refused = await Assert.ThrowsAsync<SshRequestRefusedException>(() => connection.OpenSubsystemAsync("nothing").WaitAsync(Patience));
        Assert.Equal("subsystem", refused.RequestType);
    }

    private static async Task AssertLost(Task task)
    {
        var lost = await Assert.ThrowsAsync<SshDisconnectedException>(() => task.WaitAsync(Patience));
        Assert.Equal(SshDisconnectReason.ConnectionLost, lost.Reason);
    }

    // Reads until something is thrown: returning at all would be taken for the end of the output.
    private static async Task ReadForever(Stream stream, TaskCompletionSource started)
    {
        var buffer = new byte[32 * 1024];
        long total = 0;
        while (await stream.ReadAsync(buffer) > 0)
        {
            total += buffer.Length;
            if (total > 4 << 20)
            {
                started.TrySetResult();
            }
        }
    }

    private static async Task WriteForever(Stream stream, TaskCompletionSource started)
    {
        var buffer = new byte[32 * 1024];
        for (long total = 0; ; total += buffer.Length)
        {
            await stream.WriteAsync(buffer);
            if (total > 4 << 20)
            {
                started.TrySetResult();
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KillingTheServerMidTransferThrowsFromReadingWritingAndWaiting(bool overPipes)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("Subsystem echo /bin/cat");
        await using SshConnection connection = await sshd.ConnectAsync(overPipes);
        await using SshSession reading = await connection.ExecuteAsync("cat /dev/zero").WaitAsync(Patience);
        await using SshSession writing = await connection.ExecuteAsync("cat > /dev/null").WaitAsync(Patience);
        await using SshSession stuck = await connection.ExecuteAsync("sleep 600").WaitAsync(Patience);
        await using SshSession subsystem = await connection.OpenSubsystemAsync("echo").WaitAsync(Patience);
        var read = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var written = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        Task[] tasks =
        [
            ReadForever(reading.StandardOutput, read),
            reading.StandardError.ReadAsync(new byte[1]).AsTask(),
            reading.WaitForExitAsync(),
            WriteForever(writing.StandardInput, written),
            writing.StandardOutput.ReadAsync(new byte[1]).AsTask(),
            // Nobody reads this command's input, so the write is waiting for window.
            stuck.StandardInput.WriteAsync(new byte[64 << 20]).AsTask(),
            stuck.WaitForExitAsync(),
            subsystem.StandardOutput.ReadAsync(new byte[1]).AsTask(),
            subsystem.WaitForExitAsync(),
        ];
        await Task.WhenAll(read.Task, written.Task).WaitAsync(Patience);
        Assert.All(tasks, task => Assert.False(task.IsCompleted));

        sshd.Kill();

        foreach (Task task in tasks)
        {
            await AssertLost(task);
        }

        foreach (SshSession session in new[] { reading, writing, stuck, subsystem })
        {
            await Assert.ThrowsAsync<SshDisconnectedException>(() => ReadAll(session.StandardOutput).WaitAsync(Patience));
            await Assert.ThrowsAsync<SshDisconnectedException>(() => session.StandardInput.WriteAsync(new byte[1]).AsTask());
            await Assert.ThrowsAsync<SshDisconnectedException>(() => session.WaitForExitAsync());
        }

        await Assert.ThrowsAsync<SshDisconnectedException>(() => connection.ExecuteAsync("true").WaitAsync(Patience));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MegabytesOfBinaryDataOutputErrorAndExitStatusArriveWhole(bool overPipes)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync(overPipes);
        byte[] data = Binary(3 << 20, 2);
        string copy = Path.Combine(sshd.Directory, "copy");
        await using SshSession session = await connection.ExecuteAsync($"cat > {copy}; cat {copy}; cat {copy} >&2; exit 5").WaitAsync(Patience);
        Task<byte[]> output = ReadAll(session.StandardOutput);
        Task<byte[]> error = ReadAll(session.StandardError);

        await WriteAndClose(session.StandardInput, data, 77_777).WaitAsync(Patience);

        Assert.Equal(data, await output.WaitAsync(Patience));
        Assert.Equal(data, await error.WaitAsync(Patience));
        Assert.Equal(new SshExit(5, null), await session.WaitForExitAsync().WaitAsync(Patience));
        Assert.Equal(data, await File.ReadAllBytesAsync(copy));

        SshResult collected = await connection.RunAsync($"cat {copy}; cat {copy} >&2").WaitAsync(Patience);
        Assert.True(collected.IsSuccess);
        Assert.Equal(data, collected.StandardOutputBytes.ToArray());
        Assert.Equal(data, collected.StandardErrorBytes.ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASignalEndsACommandWithItsNameAndNoStatus(bool overPipes)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync(overPipes);

        SshResult result = await connection.RunAsync("printf partial; kill -TERM $$").WaitAsync(Patience);
        Assert.Equal((null, "TERM", "partial"), (result.ExitStatus, result.ExitSignal, result.StandardOutput));
        Assert.False(result.IsSuccess);

        // The same when this side sends the signal.
        await using SshSession session = await connection.ExecuteAsync("echo ready; exec sleep 600").WaitAsync(Patience);
        await session.StandardOutput.ReadExactlyAsync(new byte[6]).AsTask().WaitAsync(Patience);
        await session.SignalAsync("INT").WaitAsync(Patience);
        Assert.Equal(new SshExit(null, "INT"), await session.WaitForExitAsync().WaitAsync(Patience));
    }

    private static async Task<SshException> ConnectFails(SshClientSettings settings) =>
        await Assert.ThrowsAnyAsync<SshException>(() => SshConnection.ConnectAsync(settings).WaitAsync(Patience));

    [Fact]
    public async Task AnUnknownOrChangedHostKeyFailsWithTheFixAndNothingIsSentToAuthenticate()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        using ISigningKey key = await sshd.ReadUserKeyAsync();
        SshClientSettings settings = sshd.Settings(key);

        string empty = Path.Combine(sshd.Directory, "empty_known_hosts");
        await File.WriteAllTextAsync(empty, string.Empty);
        var unknown = Assert.IsType<SshHostKeyUnknownException>(
            await ConnectFails(settings with { HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(empty) }));
        Assert.Contains(unknown.Fingerprint, unknown.Message, StringComparison.Ordinal);
        Assert.Contains("SshHostKeyVerifiers.Fingerprint(", unknown.Message, StringComparison.Ordinal);
        Assert.Contains("AcceptNew", unknown.Message, StringComparison.Ordinal);

        // Another key of the same type on file, here the user's.
        string changed = Path.Combine(sshd.Directory, "changed_known_hosts");
        string[] other = (await File.ReadAllTextAsync(sshd.UserKey + ".pub")).Split(' ');
        await File.WriteAllTextAsync(changed, $"[127.0.0.1]:{sshd.Port} {other[0]} {other[1]}\n");
        var mismatch = Assert.IsType<SshHostKeyMismatchException>(
            await ConnectFails(settings with { HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(changed) }));
        Assert.False(mismatch.Revoked);
        Assert.Contains(changed, mismatch.Message, StringComparison.Ordinal);
        Assert.Contains("remove the old entry", mismatch.Message, StringComparison.Ordinal);

        Assert.DoesNotContain("publickey", sshd.Log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AWrongKeyAndNoUsableMethodFailWithWhatWasTriedAndAllowed()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        using ISigningKey key = await sshd.ReadUserKeyAsync();
        SshClientSettings settings = sshd.Settings(key);
        using var generated = Ed25519PrivateKey.Generate();
        using ISigningKey wrong = PrivateKey.FromEd25519(generated);

        var refused = Assert.IsType<SshAuthenticationException>(await ConnectFails(settings with { Credentials = [SshCredential.Key(wrong)] }));
        Assert.Equal(["publickey"], refused.MethodsTried);
        Assert.Equal(["publickey"], refused.MethodsAllowed);
        Assert.Equal(Environment.UserName, refused.UserName);

        // The server takes no passwords, so there is nothing to try.
        var unusable = Assert.IsType<SshAuthenticationException>(
            await ConnectFails(settings with { Credentials = [SshCredential.Password("unused")] }));
        Assert.Empty(unusable.MethodsTried);
        Assert.Equal(["publickey"], unusable.MethodsAllowed);

        var none = Assert.IsType<SshAuthenticationException>(await ConnectFails(settings with { Credentials = [] }));
        Assert.Empty(none.MethodsTried);
    }

    [Fact]
    public async Task SessionsRunAtOnceAndARefusedVariableIsNamed()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("AcceptEnv ONESSH_ACCEPTED");
        await using SshConnection connection = await sshd.ConnectAsync();

        // All open before any finishes: each waits for its input to end.
        var sessions = new List<SshSession>();
        for (int i = 0; i < 8; i++)
        {
            sessions.Add(await connection.ExecuteAsync($"cat; exit {i}").WaitAsync(Patience));
        }

        await Task.WhenAll(sessions.Select(async (session, i) =>
        {
            byte[] data = Binary(2 << 20, i);
            Task<byte[]> output = ReadAll(session.StandardOutput);
            await WriteAndClose(session.StandardInput, data, 10_000 + i);
            Assert.Equal(data, await output);
            Assert.Equal(new SshExit(i, null), await session.WaitForExitAsync());
            await session.DisposeAsync();
        })).WaitAsync(Patience);

        var command = new SshCommand("printf '%s/%s' \"$ONESSH_ACCEPTED\" \"$ONESSH_REFUSED\"")
        {
            Environment = ImmutableDictionary<string, string>.Empty.Add("ONESSH_ACCEPTED", "yes").Add("ONESSH_REFUSED", "no"),
        };
        await using SshSession with = await connection.ExecuteAsync(command).WaitAsync(Patience);
        Assert.Equal(["ONESSH_REFUSED"], with.RefusedEnvironment);
        Assert.Equal("yes/", Encoding.UTF8.GetString(await ReadAll(with.StandardOutput).WaitAsync(Patience)));
    }

    // One side at a time gets the low threshold, or the other side's would never be reached.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HundredsOfMegabytesCrossRekeysStartedByEitherSide(bool serverStarts)
    {
        const int Blocks = 256;
        await using SshdFixture sshd = await SshdFixture.StartAsync((serverStarts ? "RekeyLimit 32M\n" : string.Empty) + "LogLevel DEBUG1");
        await using SshConnection connection = await sshd.ConnectAsync(
            change: settings => serverStarts ? settings : settings with { Limits = settings.Limits with { RekeyAfterBytes = 32 << 20 } });
        await using SshSession session = await connection.ExecuteAsync("cat").WaitAsync(Patience);
        using var sent = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var received = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long total = 0;
        long peak = 0;

        Task writing = Task.Run(async () =>
        {
            for (int i = 0; i < Blocks; i++)
            {
                byte[] block = Binary(1 << 20, i);
                sent.AppendData(block);
                await session.StandardInput.WriteAsync(block);
                peak = Math.Max(peak, GC.GetTotalMemory(forceFullCollection: false));
            }

            await session.StandardInput.DisposeAsync();
        });
        Task reading = Task.Run(async () =>
        {
            var buffer = new byte[64 * 1024];
            int count;
            while ((count = await session.StandardOutput.ReadAsync(buffer)) > 0)
            {
                received.AppendData(buffer, 0, count);
                total += count;
            }
        });
        await Task.WhenAll(writing, reading).WaitAsync(TimeSpan.FromMinutes(5));

        Assert.Equal((long)Blocks << 20, total);
        Assert.Equal(sent.GetHashAndReset(), received.GetHashAndReset());
        Assert.Equal(new SshExit(0, null), await session.WaitForExitAsync().WaitAsync(Patience));
        int exchanges = sshd.Log.Split("SSH2_MSG_NEWKEYS received").Length - 1;
        Assert.True(exchanges > 8, $"only {exchanges} key exchanges");
        Assert.True(peak < 512L << 20, $"the heap reached {peak} bytes");
    }
}
