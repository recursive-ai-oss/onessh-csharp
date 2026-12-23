using System.Text;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Tests.Scp;

/// <summary>A download from a server that sends what it likes (CVE-2019-6109 to 6111, CVE-2018-20685 and relatives, from their
/// public advisories). Nothing may appear outside what was asked for, and nothing unfinished may be left.</summary>
public sealed class ScpHostileServerTests : IDisposable
{
    private readonly string _sandbox = Directory.CreateTempSubdirectory("onessh-scp-").FullName;

    private string Target => Path.Combine(_sandbox, "target");

    public ScpHostileServerTests() => Directory.CreateDirectory(Target);

    public void Dispose() => Directory.Delete(_sandbox, recursive: true);

    /// <summary>Plays <paramref name="server"/> against a download of <c>want</c> into the target directory.</summary>
    private async Task<SshScpException> RefusedAsync(string server, ScpOptions? options = null)
    {
        var error = await Assert.ThrowsAsync<SshScpException>(() => ReceiveAsync(Encoding.UTF8.GetBytes(server), options));
        return error;
    }

    private async Task ReceiveAsync(byte[] server, ScpOptions? options = null, string? localPath = null)
    {
        options ??= new ScpOptions { Recursive = true };
        using var target = new ScpFileTarget(localPath ?? Target, options.Preserve);
        await ScpSink.ReceiveAsync(new ScpReader(new MemoryStream(server)), new ScpWriter(new MemoryStream()), "want", target, options, default);
        target.Commit();
    }

    private string[] Everything() => [.. Directory.EnumerateFileSystemEntries(_sandbox, "*",
        new EnumerationOptions { AttributesToSkip = 0, RecurseSubdirectories = true }).Select(p => Path.GetRelativePath(_sandbox, p).Replace(Path.DirectorySeparatorChar, '/')).Order(StringComparer.Ordinal)];

    private static string File_(string name, string content = "x") => $"C0644 {content.Length} {name}\n{content}\0";

    private static string Tree(params string[] inside) => "D0755 0 want\n" + string.Concat(inside) + "E\n";

    [Theory]
    [InlineData("../escaped")]
    [InlineData("..")]
    [InlineData(".")]
    [InlineData("sub/file")]
    [InlineData("/etc/passwd")]
    [InlineData("..\\escaped")]
    [InlineData("C:escaped")]
    [InlineData("bell\u0007")]
    [InlineData("esc\u001b[2K")]
    public async Task ANameThatIsNotAPlainNameIsRefusedAtAnyDepth(string name)
    {
        foreach (string server in new[] { File_(name), Tree(File_(name)), Tree($"D0755 0 {name}\nE\n") })
        {
            SshScpException error = await RefusedAsync(server);
            Assert.Contains("refused because", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(error.Message, c => char.IsControl(c));
            Assert.Equal(["target"], Everything());
        }
    }

    [Fact]
    public async Task AnEmptyNameIsNotARecord()
    {
        await RefusedAsync("D0777 0 \n");
        await RefusedAsync("C0644 0 \n\0");
        Assert.Equal(["target"], Everything());
    }

    [Fact]
    public async Task ANameThatIsNotUtf8IsRefused()
    {
        byte[] server = [.. "C0644 0 "u8, 0xff, 0xfe, (byte)'\n', 0];
        await Assert.ThrowsAsync<SshScpException>(() => ReceiveAsync(server));
        Assert.Equal(["target"], Everything());
    }

    [Fact]
    public async Task AFileThatWasNotAskedForIsRefused()
    {
        SshScpException error = await RefusedAsync(File_(".bashrc"));
        Assert.Contains("was asked for", error.Message, StringComparison.Ordinal);
        Assert.Equal(["target"], Everything());
    }

    [Theory]
    [InlineData("want")]
    [InlineData("extra")]
    public async Task ASecondThingAfterWhatWasAskedForIsRefused(string second)
    {
        SshScpException error = await RefusedAsync(File_("want") + File_(second));
        Assert.Contains("not asked for", error.Message, StringComparison.Ordinal);
        await RefusedAsync(Tree(File_("in")) + File_(second));
        Assert.Equal(["target"], Everything());
    }

    [Fact]
    public async Task ADirectoryForAFileIsRefused()
    {
        SshScpException error = await RefusedAsync(Tree(File_("in")), new ScpOptions());
        Assert.Contains("Recursive", error.Message, StringComparison.Ordinal);
        Assert.Equal(["target"], Everything());
    }

    [Fact]
    public async Task SizeDepthAndCountAreBounded()
    {
        var limits = new ScpOptions { Recursive = true, MaxBytes = 3, MaxDepth = 2, MaxEntries = 3 };
        Assert.Contains("MaxBytes", (await RefusedAsync("C0644 4 want\nxxxx\0", limits)).Message, StringComparison.Ordinal);
        Assert.Contains("MaxBytes", (await RefusedAsync(Tree(File_("a", "xx"), File_("b", "xx")), limits)).Message, StringComparison.Ordinal);
        Assert.Contains("MaxBytes", (await RefusedAsync("C0644 9223372036854775807 want\n", limits)).Message, StringComparison.Ordinal);
        await RefusedAsync("C0644 9223372036854775808 want\n", limits);
        Assert.Contains("MaxDepth", (await RefusedAsync("D0755 0 want\nD0755 0 a\nD0755 0 b\n", limits)).Message, StringComparison.Ordinal);
        Assert.Contains("MaxEntries", (await RefusedAsync(Tree(File_("a", ""), File_("b", ""), File_("c", "")), limits)).Message, StringComparison.Ordinal);
        Assert.Contains("too long", (await RefusedAsync("C0644 1 " + new string('n', 9000) + "\n")).Message, StringComparison.Ordinal);
        Assert.Equal(["target"], Everything());
    }

    [Theory]
    [InlineData("")]
    [InlineData("E\n")]
    [InlineData("C0644 10 want\nshort")]
    [InlineData("C0644 1 want\nx")]
    [InlineData("C0644 1 want\nx\u0001scp: read failed\n")]
    [InlineData("D0755 0 want\n")]
    [InlineData("D0755 0 want\nC0644 1 a\nx\0")]
    [InlineData("D0755 0 want\nC0644 1 a\nx\0\u0001scp: b: Permission denied\nE\n")]
    [InlineData("T1 0 1 0\n")]
    [InlineData("T1 0 1 0\nT1 0 1 0\n")]
    [InlineData("D0755 0 want\nT1 0 1 0\nE\n")]
    [InlineData("T99999999999999999999 0 1 0\n")]
    [InlineData("C9999 1 want\n")]
    [InlineData("C0644 -1 want\n")]
    [InlineData("Welcome to the server!\n")]
    [InlineData("\u0002scp: fatal\n")]
    public async Task ATransferThatIsBrokenOrCutShortLeavesNothing(string server)
    {
        await RefusedAsync(server);
        Assert.Equal(["target"], Everything());
    }

    [Fact]
    public async Task AnErrorMessageCannotDriveTheTerminal()
    {
        SshScpException error = await RefusedAsync("\u0001\u001b]0;title\u0007\rfine\n");
        Assert.DoesNotContain(error.Message, c => char.IsControl(c));
    }

    [Fact]
    public async Task AnExistingFileIsUntouchedByAFailedDownload()
    {
        string existing = Path.Combine(Target, "want");
        File.WriteAllText(existing, "mine");
        await RefusedAsync("C0644 10 want\nshort");
        await RefusedAsync(File_("want") + File_("want"));
        Assert.Equal("mine", File.ReadAllText(existing));
        Assert.Equal(["target", "target/want"], Everything());
    }

    [Fact]
    public async Task IntoAnExistingTreeFinishedFilesStayAndTheUnfinishedOneDoesNot()
    {
        Directory.CreateDirectory(Path.Combine(Target, "want"));
        File.WriteAllText(Path.Combine(Target, "want", "b"), "old");
        await RefusedAsync("D0755 0 want\n" + File_("a", "new") + "C0644 10 b\nshort");
        Assert.Equal("new", File.ReadAllText(Path.Combine(Target, "want", "a")));
        Assert.Equal("old", File.ReadAllText(Path.Combine(Target, "want", "b")));
        Assert.Equal(["target", "target/want", "target/want/a", "target/want/b"], Everything());
    }

    [Fact]
    public async Task ANewTreeWithUnwritableDirectoriesIsStillRemoved()
    {
        await RefusedAsync("D0500 0 want\nD0000 0 a\n" + File_("f") + "E\n", new ScpOptions { Recursive = true, Preserve = true });
        Assert.Equal(["target"], Everything());
    }

    [Theory]
    [InlineData("file")]
    [InlineData("directory")]
    [InlineData("dangling")]
    [InlineData("top")]
    public async Task ALinkInTheTargetIsNotWrittenThrough(string kind)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs symbolic links");
        string outside = Directory.CreateDirectory(Path.Combine(_sandbox, "outside")).FullName;
        string secret = Path.Combine(outside, "secret");
        File.WriteAllText(secret, "mine");
        string want = Path.Combine(Target, "want");
        if (kind == "top")
        {
            Directory.CreateSymbolicLink(want, outside);
        }
        else
        {
            Directory.CreateDirectory(want);
            string link = Path.Combine(want, "l");
            _ = kind == "directory"
                ? Directory.CreateSymbolicLink(link, outside)
                : File.CreateSymbolicLink(link, kind == "file" ? secret : Path.Combine(outside, "missing"));
        }

        string server = kind switch
        {
            "directory" => Tree($"D0755 0 l\n{File_("secret", "theirs")}E\n"),
            "top" => Tree(File_("secret", "theirs")),
            _ => Tree(File_("l", "theirs")),
        };
        var error = await Assert.ThrowsAsync<IOException>(() => ReceiveAsync(Encoding.UTF8.GetBytes(server)));

        Assert.Contains("symbolic link", error.Message, StringComparison.Ordinal);
        Assert.Equal("mine", File.ReadAllText(secret));
        Assert.Equal([secret], Directory.GetFileSystemEntries(outside));
    }

    private const UnixFileMode Special = UnixFileMode.SetUser | UnixFileMode.SetGroup | UnixFileMode.StickyBit;

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SetIdAndStickyBitsAreNeverApplied(bool preserve)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows has no such bits");
        var options = new ScpOptions { Recursive = true, Preserve = preserve };
        byte[] server = Encoding.UTF8.GetBytes("D7777 0 want\nC4755 1 u\nx\0C2755 1 g\nx\0C1644 1 t\nx\0D7755 0 d\nE\nE\n");

        // A new tree, then the same again into the one that is now there.
        for (int i = 0; i < 2; i++)
        {
            await ReceiveAsync(server, options);
            foreach (string path in Everything())
            {
                Assert.Equal((path, UnixFileMode.None), (path, File.GetUnixFileMode(Path.Combine(_sandbox, path)) & Special));
            }
        }

        await ReceiveAsync(Encoding.UTF8.GetBytes("C6755 1 want\nx\0"), options, Path.Combine(_sandbox, "single"));
        Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(Path.Combine(_sandbox, "single")) & Special);
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReplacingASetIdFileDoesNotGiveTheNewContentItsBits(bool preserve)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows has no such bits");
        string existing = Path.Combine(Target, "want");
        File.WriteAllText(existing, "mine");
        File.SetUnixFileMode(existing, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.SetUser | UnixFileMode.SetGroup);

        await ReceiveAsync(Encoding.UTF8.GetBytes("C0755 1 want\nx\0"), new ScpOptions { Preserve = preserve });

        Assert.Equal("x", File.ReadAllText(existing));
        Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(existing) & Special);
    }

    [Fact]
    public async Task ALinkWhereASingleFileGoesIsNotWrittenThrough()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs symbolic links");
        string secret = Path.Combine(_sandbox, "secret");
        File.WriteAllText(secret, "mine");
        File.CreateSymbolicLink(Path.Combine(Target, "want"), secret);

        foreach (string localPath in new[] { Target, Path.Combine(Target, "want") })
        {
            await Assert.ThrowsAsync<IOException>(() => ReceiveAsync(Encoding.UTF8.GetBytes(File_("want", "theirs")), localPath: localPath));
        }

        Assert.Equal("mine", File.ReadAllText(secret));
    }

    [Fact]
    public async Task TheNamedDestinationDirectoryMayItselfBeALink()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "needs symbolic links");
        string link = Path.Combine(_sandbox, "link");
        Directory.CreateSymbolicLink(link, Target);

        await ReceiveAsync(Encoding.UTF8.GetBytes(File_("want")), localPath: link);

        Assert.Equal("x", File.ReadAllText(Path.Combine(Target, "want")));
    }

    [Fact]
    public async Task AGoodTransferIntoANewPathTakesThatName()
    {
        await ReceiveAsync(Encoding.UTF8.GetBytes(Tree(File_("a"), "D0755 0 d\nE\n")), localPath: Path.Combine(Target, "new"));
        Assert.Equal(["target", "target/new", "target/new/a", "target/new/d"], Everything());
    }

    [Theory]
    [InlineData("CON")]
    [InlineData("nul.txt")]
    [InlineData("Com1 .log")]
    [InlineData("trailing.")]
    [InlineData("trailing ")]
    [InlineData(".. ")]
    [InlineData("ab:stream")]
    [InlineData("a|b")]
    public void WindowsAlsoRefusesWhatItWouldReadAsSomethingElse(string name)
    {
        Assert.NotNull(ScpText.NameRefusal(name, windows: true));
        Assert.Null(ScpText.NameRefusal(name, windows: false));
    }

    [Theory]
    [InlineData("plain", "'plain'")]
    [InlineData("it's $(a) `b` \"c\"; *", "'it'\\''s $(a) `b` \"c\"; *'")]
    [InlineData("-n", "'-n'")]
    public void RemotePathsAreQuotedForAPosixShell(string path, string quoted) =>
        Assert.Equal($"scp -r -p -t -- {quoted}", Encoding.UTF8.GetString(SshConnection.ScpCommand('t', recursive: true, preserve: true, path)));
}
