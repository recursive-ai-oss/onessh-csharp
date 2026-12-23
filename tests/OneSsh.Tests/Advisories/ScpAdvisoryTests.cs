using System.Net;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;
using OneSsh.Tests.Server;

namespace OneSsh.Tests.Advisories;

/// <summary>Downloads through the public API from a server whose <c>scp</c> is whatever the test says it is, after the public
/// descriptions of CVE-2018-20685 and CVE-2019-6109 to 6111. <c>Scp/ScpHostileServerTests.cs</c> has the record-level cases.</summary>
public sealed class ScpAdvisoryTests : IDisposable
{
    private readonly string _sandbox = Directory.CreateTempSubdirectory("onessh-scpa-").FullName;

    private string Target => Path.Combine(_sandbox, "target");

    public ScpAdvisoryTests() => Directory.CreateDirectory(Target);

    public void Dispose() => Directory.Delete(_sandbox, recursive: true);

    private string[] Everything() => [.. Directory.EnumerateFileSystemEntries(_sandbox, "*",
        new EnumerationOptions { AttributesToSkip = 0, RecurseSubdirectories = true })
        .Select(p => Path.GetRelativePath(_sandbox, p).Replace(Path.DirectorySeparatorChar, '/')).Order(StringComparer.Ordinal)];

    // An scp source that writes the script without waiting to be asked, then either ends or says nothing more.
    private static async Task<(SshServerListener, SshConnection)> ServeAsync(string script, string errorText = "", bool stall = false)
    {
        SshHostKey hostKey = new(TestKeys.Ed25519());
        SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
        {
            HostKeys = [hostKey],
            Authenticator = SshAuthenticators.Password((user, _, _) => ValueTask.FromResult<SshPrincipal?>(new SshPrincipal(user))),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = async (session, cancellationToken) =>
            {
                await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(script), cancellationToken);
                await session.StandardOutput.FlushAsync(cancellationToken);
                await session.StandardError.WriteAsync(Encoding.UTF8.GetBytes(errorText), cancellationToken);
                await session.StandardError.FlushAsync(cancellationToken);
                if (stall)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }

                return errorText.Length == 0 ? 0 : 1;
            },
        });
        SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = listener.LocalEndPoint.Port,
            UserName = "alice",
            Credentials = [SshCredential.Password("pw")],
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(hostKey.PublicKey),
        }).WaitAsync(Servers.Patience);
        return (listener, connection);
    }

    private async Task<T> DownloadFailsAsync<T>(string script, string errorText = "", ScpOptions? options = null)
        where T : Exception
    {
        (SshServerListener listener, SshConnection connection) = await ServeAsync(script, errorText);
        await using (listener)
        await using (connection)
        {
            return await Assert.ThrowsAsync<T>(() => connection.DownloadAsync("want", Target,
                options ?? new ScpOptions { Recursive = true, Preserve = true }).WaitAsync(Servers.Patience));
        }
    }

    // CVE-2018-20685: a directory record naming "." or nothing changed the mode of the directory being copied into.
    [Theory]
    [InlineData(".")]
    [InlineData("")]
    [InlineData("..")]
    public async Task TheDirectoryCopiedIntoKeepsItsModeAndTime(string name)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix file modes.");
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        UnixFileMode mode = File.GetUnixFileMode(Target);
        var time = new DateTime(2001, 2, 3, 4, 5, 6, DateTimeKind.Utc);
        Directory.SetLastWriteTimeUtc(Target, time);

        await DownloadFailsAsync<SshScpException>($"T1 0 1 0\nD0000 0 {name}\nE\n");
        await DownloadFailsAsync<SshScpException>($"T1 0 1 0\nD0777 0 {name}\nE\n");

        Assert.Equal(mode, File.GetUnixFileMode(Target));
        Assert.Equal(time, Directory.GetLastWriteTimeUtc(Target));
        Assert.Equal(["target"], Everything());
    }

    // CVE-2019-6109: names and messages that rewrite or reorder what the terminal shows.
    [Theory]
    [InlineData("C0644 0 a\u001b[2Kb\n")]
    [InlineData("C0644 0 a\rb\n")]
    [InlineData("C0644 0 a\u202egpj.exe\n")] // not the name asked for, and it reorders what follows
    [InlineData("\u0001scp: \u001b]0;title\u0007 \u202e \u2028 \u200b \u009b2J\n")]
    [InlineData("nonsense \u001b[2J \u2066\n")]
    public async Task WhatTheServerSaysCannotDriveOrReorderATerminal(string script)
    {
        SshScpException error = await DownloadFailsAsync<SshScpException>(script);
        AssertInert(error.Message);
        Assert.Equal(["target"], Everything());
    }

    // CVE-2019-6110: the same through the remote program's standard error.
    [Fact]
    public async Task TheRemoteStandardErrorCannotDriveOrReorderATerminal()
    {
        SshScpException error = await DownloadFailsAsync<SshScpException>("", "gone\u001b[1A\u001b[2K\r\u202e\u2029done\n");
        Assert.Contains("It wrote: gone", error.Message, StringComparison.Ordinal);
        AssertInert(error.Message);
    }

    private static void AssertInert(string shown) => Assert.DoesNotContain(shown, c => char.IsControl(c)
        || char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.Format
            or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator);

    // CVE-2019-6111: things that were not asked for.
    [Theory]
    [InlineData("C0644 1 .bashrc\nx\0")]
    [InlineData("C0644 1 want\nx\0C0644 1 .bashrc\nx\0")]
    [InlineData("D0755 0 .ssh\nE\n")]
    [InlineData("D0755 0 want\nE\nD0755 0 .ssh\nE\n")]
    [InlineData("D0755 0 want\nC0644 1 ../out\nx\0E\n")]
    public async Task OnlyWhatWasAskedForIsWritten(string script)
    {
        await DownloadFailsAsync<SshScpException>(script);
        Assert.DoesNotContain(Everything(), path => path.Contains("bashrc", StringComparison.Ordinal)
            || path.Contains(".ssh", StringComparison.Ordinal) || path.Contains("out", StringComparison.Ordinal));
    }

    private const string HalfATree = "D0755 0 want\nC0644 3 a\nabc\0D0755 0 d\nC0644 3 done\nabc\0C0644 100 b\nhalf";

    private sealed class CancelAt(string path, CancellationTokenSource source) : IProgress<ScpProgress>
    {
        public void Report(ScpProgress value)
        {
            if (value.Path == path)
            {
                source.Cancel();
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancellingPartWayLeavesNothingHalfWrittenUnderItsName(bool intoAnExistingTree)
    {
        if (intoAnExistingTree)
        {
            Directory.CreateDirectory(Path.Combine(Target, "want", "d"));
            File.WriteAllText(Path.Combine(Target, "want", "d", "b"), "old");
        }

        (SshServerListener listener, SshConnection connection) = await ServeAsync(HalfATree, stall: true);
        await using (listener)
        await using (connection)
        {
            using var cancel = new CancellationTokenSource();
            var options = new ScpOptions { Recursive = true, Progress = new CancelAt("want/d/b", cancel) };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => connection.DownloadAsync("want", Target, options, cancel.Token).WaitAsync(Servers.Patience));
        }

        string[] kept = intoAnExistingTree
            ? ["target", "target/want", "target/want/a", "target/want/d", "target/want/d/b", "target/want/d/done"]
            : ["target"];
        Assert.Equal(kept, Everything());
        if (intoAnExistingTree)
        {
            Assert.Equal("old", File.ReadAllText(Path.Combine(Target, "want", "d", "b")));
        }
    }
}
