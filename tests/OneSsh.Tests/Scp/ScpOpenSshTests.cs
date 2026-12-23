using System.Security.Cryptography;
using System.Text;
using System.Threading;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Tests.Scp;

/// <summary>Transfers with OpenSSH's <c>scp</c> on the far side, run by its <c>sshd</c>.</summary>
[Collection(nameof(ProcessEnvironment))]
[System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
public sealed class ScpOpenSshTests : IDisposable
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private readonly string _work = Directory.CreateTempSubdirectory("onessh-scp-").FullName;

    public void Dispose() => Directory.Delete(_work, recursive: true);

    private string Here(params string[] names) => Path.Combine([_work, .. names]);

    // The scp of the installation under test, not whatever the system has.
    private static Task<SshdFixture> StartAsync(string? path = null) => SshdFixture.StartAsync(
        $"SetEnv PATH={path ?? Path.Combine(Environment.GetEnvironmentVariable("ONESSH_OPENSSH") ?? "", "bin")}:/usr/bin:/bin");

    private static byte[] Noise(int length) => RandomNumberGenerator.GetBytes(length);

    private static string[] Describe(string root) => [.. Directory.EnumerateFileSystemEntries(root, "*",
            new EnumerationOptions { AttributesToSkip = 0, RecurseSubdirectories = true })
        .Select(p => Directory.Exists(p)
            ? $"{Path.GetRelativePath(root, p)}/ {File.GetUnixFileMode(p)}"
            : $"{Path.GetRelativePath(root, p)} {File.GetUnixFileMode(p)} {Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p)))}")
        .Order(StringComparer.Ordinal)];

    private string SampleTree()
    {
        string tree = Here("tree");
        Directory.CreateDirectory(Path.Combine(tree, "a b", "deeper"));
        Directory.CreateDirectory(Path.Combine(tree, "empty"));
        File.WriteAllBytes(Path.Combine(tree, ".hidden"), Noise(10));
        File.WriteAllBytes(Path.Combine(tree, "nothing"), []);
        File.WriteAllBytes(Path.Combine(tree, "a b", "it's $HOME `x` *.bin"), Noise(300_000));
        File.WriteAllBytes(Path.Combine(tree, "a b", "deeper", "naïve-文件"), Noise(70_000));
        File.SetUnixFileMode(Path.Combine(tree, ".hidden"), UnixFileMode.UserRead);
        return tree;
    }

    [Fact]
    public async Task TheRemoteScpIsTheInstallationsOwn()
    {
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        SshResult result = await connection.RunAsync("command -v scp").WaitAsync(Patience);
        Assert.StartsWith(Environment.GetEnvironmentVariable("ONESSH_OPENSSH")!, result.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ATreeRoundTripsByteForByteWithItsModesAndTimes()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs a local sshd");
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        string tree = SampleTree();
        var then = new DateTime(2001, 2, 3, 4, 5, 6, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(Path.Combine(tree, "nothing"), then);
        Directory.SetLastWriteTimeUtc(Path.Combine(tree, "empty"), then);
        var options = new ScpOptions { Recursive = true, Preserve = true };
        string remote = Here("remote's copy");

        await connection.UploadAsync(tree, remote, options).WaitAsync(Patience);
        Assert.Equal(Describe(tree), Describe(remote));
        Assert.Equal(then, File.GetLastWriteTimeUtc(Path.Combine(remote, "nothing")));
        Assert.Equal(then, Directory.GetLastWriteTimeUtc(Path.Combine(remote, "empty")));

        string back = Here("back");
        await connection.DownloadAsync(remote + "/", back, options).WaitAsync(Patience);
        Assert.Equal(Describe(tree), Describe(back));
        Assert.Equal(then, File.GetLastWriteTimeUtc(Path.Combine(back, "nothing")));
        Assert.Equal(then, Directory.GetLastWriteTimeUtc(Path.Combine(back, "empty")));

        // Into a directory that exists, both ways: a new entry of the source's name, then the same again over it. The far
        // scp writes a file in place, so it has to be writable.
        File.SetUnixFileMode(Path.Combine(tree, ".hidden"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.SetUnixFileMode(Path.Combine(remote, ".hidden"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        string into = Directory.CreateDirectory(Here("into")).FullName;
        for (int i = 0; i < 2; i++)
        {
            await connection.DownloadAsync(remote, into, new ScpOptions { Recursive = true }).WaitAsync(Patience);
            await connection.UploadAsync(tree, into, new ScpOptions { Recursive = true, Preserve = true }).WaitAsync(Patience);
            Assert.Equal(Describe(tree), Describe(Path.Combine(into, "tree")));
            Assert.Equal(Describe(tree), Describe(Path.Combine(into, "remote's copy")));
        }
    }

    [Fact]
    public async Task AFileAndAStreamRoundTrip()
    {
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        byte[] data = Noise(3_000_000);
        File.WriteAllBytes(Here("source"), data);
        var reports = new List<ScpProgress>();
        var progress = new Collect(reports);

        await connection.UploadAsync(Here("source"), Here("-r it's; $(false)"), new ScpOptions { Progress = progress }).WaitAsync(Patience);
        Assert.Equal(data, File.ReadAllBytes(Here("-r it's; $(false)")));
        Assert.Equal(new ScpProgress("source", data.Length, data.Length), reports[^1]);

        await connection.DownloadAsync(Here("-r it's; $(false)"), Here("back")).WaitAsync(Patience);
        Assert.Equal(data, File.ReadAllBytes(Here("back")));

        await connection.UploadAsync(new MemoryStream(data), 1_000_000, Here("from-stream"),
            new ScpOptions { StreamMode = UnixFileMode.UserRead | UnixFileMode.UserWrite }).WaitAsync(Patience);
        Assert.Equal(data[..1_000_000], File.ReadAllBytes(Here("from-stream")));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Here("from-stream")));

        var downloaded = new MemoryStream();
        await connection.DownloadAsync(Here("from-stream"), downloaded).WaitAsync(Patience);
        Assert.Equal(data[..1_000_000], downloaded.ToArray());

        // An existing file keeps its own mode, here and there, unless the mode was asked for.
        File.SetUnixFileMode(Here("back"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        await connection.DownloadAsync(Here("from-stream"), Here("back")).WaitAsync(Patience);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Here("back")));
        Assert.Equal(1_000_000, new FileInfo(Here("back")).Length);
    }

    [Fact]
    public async Task AnUploadFollowsLinksSendsAPipeAsEmptyAndStopsAtALoop()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs a local sshd");
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        string tree = Directory.CreateDirectory(Here("links")).FullName;
        File.WriteAllText(Here("elsewhere"), "through");
        File.CreateSymbolicLink(Path.Combine(tree, "file"), Here("elsewhere"));
        using (var mkfifo = System.Diagnostics.Process.Start("mkfifo", [Path.Combine(tree, "pipe")]))
        {
            await mkfifo.WaitForExitAsync();
        }

        await connection.UploadAsync(tree, Here("copy"), new ScpOptions { Recursive = true }).WaitAsync(Patience);
        Assert.Equal("through", File.ReadAllText(Here("copy", "file")));
        Assert.Equal(0, new FileInfo(Here("copy", "pipe")).Length);

        Directory.CreateSymbolicLink(Path.Combine(tree, "loop"), ".");
        var error = await Assert.ThrowsAsync<SshScpException>(
            () => connection.UploadAsync(tree, Here("again"), new ScpOptions { Recursive = true }).WaitAsync(Patience));
        Assert.Contains("contains it", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WhatTheServerRefusesIsReportedAndLeavesNothingHere()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs a local sshd");
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        File.WriteAllText(Here("f"), "x");
        string tree = SampleTree();
        File.SetUnixFileMode(Path.Combine(tree, "a b", "deeper", "naïve-文件"), UnixFileMode.None);
        string closed = Directory.CreateDirectory(Here("closed"), UnixFileMode.UserRead | UnixFileMode.UserExecute).FullName;

        var missing = await Assert.ThrowsAsync<SshScpException>(() => connection.DownloadAsync(Here("absent"), Here("x")).WaitAsync(Patience));
        Assert.Contains("No such file", missing.Message, StringComparison.Ordinal);
        var directory = await Assert.ThrowsAsync<SshScpException>(() => connection.DownloadAsync(tree, Here("x")).WaitAsync(Patience));
        Assert.Contains("not a regular file", directory.Message, StringComparison.Ordinal);
        var denied = await Assert.ThrowsAsync<SshScpException>(() => connection.UploadAsync(Here("f"), closed + "/f").WaitAsync(Patience));
        Assert.Contains("Permission denied", denied.Message, StringComparison.Ordinal);
        var unreadable = await Assert.ThrowsAsync<SshScpException>(
            () => connection.DownloadAsync(tree, Here("x"), new ScpOptions { Recursive = true }).WaitAsync(Patience));
        Assert.Contains("Permission denied", unreadable.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentException>(() => connection.UploadAsync(tree, Here("x")));
        await Assert.ThrowsAsync<ArgumentException>(() => connection.DownloadAsync("a/..", Here("x")));

        Assert.False(Path.Exists(Here("x")));
        Assert.Empty(Directory.GetFileSystemEntries(_work, ".onessh-*"));
    }

    [Fact]
    public async Task AServerWithoutScpSaysSo()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync("ForceCommand echo 'sh: scp: not found' >&2; exit 127");
        await using SshConnection connection = await sshd.ConnectAsync();

        var error = await Assert.ThrowsAsync<SshScpException>(() => connection.DownloadAsync("f", Here("x")).WaitAsync(Patience));

        Assert.Contains("status 127", error.Message, StringComparison.Ordinal);
        Assert.Contains("scp: not found", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AHostileServerWritesNothingOutsideWhatWasAskedFor()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync(@"ForceCommand printf 'C0644 2 ../escaped\nhi\0'; cat >/dev/null");
        await using SshConnection connection = await sshd.ConnectAsync();
        string target = Directory.CreateDirectory(Here("target")).FullName;

        await Assert.ThrowsAsync<SshScpException>(() => connection.DownloadAsync("want", target).WaitAsync(Patience));

        Assert.Equal([target], Directory.GetFileSystemEntries(_work));
        Assert.Empty(Directory.GetFileSystemEntries(target));
    }

    [Fact]
    public async Task ARemoteFailureAfterAWholeTransferLeavesNoNewFile()
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync(@"ForceCommand printf 'C0644 2 want\nhi\0'; head -c 3 >/dev/null; exit 1");
        await using SshConnection connection = await sshd.ConnectAsync();
        string target = Directory.CreateDirectory(Here("target")).FullName;

        await Assert.ThrowsAsync<SshScpException>(() => connection.DownloadAsync("want", target).WaitAsync(Patience));

        Assert.Empty(Directory.GetFileSystemEntries(target, "*", new EnumerationOptions { AttributesToSkip = 0 }));
    }

    [Theory]
    [InlineData(@"printf '\1\033]0;t\007\r\n'")]
    [InlineData(@"printf '\033]0;t\007\r' >&2; exit 1")]
    public async Task WhatTheServerSaysCannotDriveTheTerminalInEitherDirection(string says)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync($"ForceCommand {says}");
        await using SshConnection connection = await sshd.ConnectAsync();

        foreach (Task copy in new[]
        {
            connection.DownloadAsync("want", Here("x")),
            connection.UploadAsync(new MemoryStream(new byte[1]), 1, "want"),
        })
        {
            var error = await Assert.ThrowsAsync<SshScpException>(() => copy.WaitAsync(Patience));
            Assert.Contains("]0;t", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(error.Message, c => char.IsControl(c));
        }
    }

    [Fact]
    public async Task WhatCannotBeSentAsAskedFailsTheUpload()
    {
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        string tree = Directory.CreateDirectory(Here("up", "d", "e")).Parent!.Parent!.FullName;
        File.WriteAllText(Path.Combine(tree, "a"), "12");
        File.WriteAllText(Path.Combine(tree, "b"), "34");

        async Task Fails(string expected, Task copy) =>
            Assert.Contains(expected, (await Assert.ThrowsAsync<SshScpException>(() => copy.WaitAsync(Patience))).Message, StringComparison.Ordinal);

        var recursive = new ScpOptions { Recursive = true };
        await Fails("MaxBytes", connection.UploadAsync(tree, Here("1"), recursive with { MaxBytes = 3 }));
        await Fails("MaxEntries", connection.UploadAsync(tree, Here("2"), recursive with { MaxEntries = 3 }));
        await Fails("MaxDepth", connection.UploadAsync(tree, Here("3"), recursive with { MaxDepth = 2 }));
        await Fails("ended after 3 of 10", connection.UploadAsync(new MemoryStream(new byte[3]), 10, Here("4")));
        File.WriteAllText(Path.Combine(tree, "line\nfeed"), "x");
        await Fails("cannot be sent", connection.UploadAsync(tree, Here("5"), recursive));
        await Assert.ThrowsAsync<ArgumentException>(() => connection.DownloadAsync("a\0b", Here("x")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADownloadCancelledOrCutOffPartWayLeavesNothing(bool cut)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs a local sshd");
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        File.WriteAllBytes(Here("big"), Noise(32 * 1024 * 1024));
        string target = Directory.CreateDirectory(Here("target")).FullName;
        using var cancel = new CancellationTokenSource();
        var progress = new Act(() =>
        {
            if (cut)
            {
                sshd.Kill();
            }
            else
            {
                cancel.Cancel();
            }
        });

        Task copy = connection.DownloadAsync(Here("big"), target, new ScpOptions { Progress = progress }, cancel.Token).WaitAsync(Patience);

        if (cut)
        {
            await Assert.ThrowsAsync<SshDisconnectedException>(() => copy);
        }
        else
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => copy);
        }

        Assert.Empty(Directory.GetFileSystemEntries(target, "*", new EnumerationOptions { AttributesToSkip = 0 }));
    }

    [Fact]
    public async Task ACancelledUploadLeavesAShortFileOnTheServer()
    {
        await using SshdFixture sshd = await StartAsync();
        await using SshConnection connection = await sshd.ConnectAsync();
        File.WriteAllBytes(Here("big"), Noise(32 * 1024 * 1024));
        File.WriteAllBytes(Here("old"), new byte[48 * 1024 * 1024]);
        foreach (string name in new[] { "new", "old" })
        {
            using var cancel = new CancellationTokenSource();
            long sent = 0;
            var progress = new Act(() =>
            {
                if (Interlocked.Increment(ref sent) == 100)
                {
                    cancel.Cancel();
                }
            });

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => connection.UploadAsync(Here("big"), Here(name), new ScpOptions { Progress = progress }, cancel.Token).WaitAsync(Patience));
        }

        await Task.Delay(1000);
        Assert.InRange(new FileInfo(Here("new")).Length, 0, (32 * 1024 * 1024) - 1);

        // The documented hazard: a file that was there keeps its length, so it looks whole.
        Assert.Equal(48 * 1024 * 1024, new FileInfo(Here("old")).Length);
    }

    [Fact]
    public async Task TheOneLineCallsCopyUpAndDown()
    {
        await using SshdFixture sshd = await StartAsync();
        string? home = Environment.GetEnvironmentVariable("HOME");
        string destination = $"ssh://{Environment.UserName}@127.0.0.1:{sshd.Port}";
        File.WriteAllText(Here("f"), "hello");
        try
        {
            Environment.SetEnvironmentVariable("HOME", sshd.Home);
            await Ssh.UploadAsync(destination, Here("f"), Here("g")).WaitAsync(Patience);
            await Ssh.DownloadAsync(destination, Here("g"), Here("h")).WaitAsync(Patience);
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", home);
        }

        Assert.Equal("hello", File.ReadAllText(Here("h"), Encoding.UTF8));
    }

    private sealed class Collect(List<ScpProgress> into) : IProgress<ScpProgress>
    {
        public void Report(ScpProgress value) => into.Add(value);
    }

    private sealed class Act(Action action) : IProgress<ScpProgress>
    {
        public void Report(ScpProgress value) => action();
    }
}
