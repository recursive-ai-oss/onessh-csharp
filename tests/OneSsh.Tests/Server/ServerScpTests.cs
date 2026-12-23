using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Scp;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal.Unix;

namespace OneSsh.Tests.Server;

public class ScpCommandTests
{
    [Theory]
    [InlineData(false, Architecture.X64, 0x20000, 0x10000)]
    [InlineData(false, Architecture.Arm64, 0x8000, 0x4000)]
    [InlineData(true, Architecture.Arm64, 0x100, 0x100000)]
    [InlineData(false, Architecture.Ppc64le, 0, 0)]
    [InlineData(false, Architecture.S390x, 0, 0)]
    [InlineData(false, Architecture.RiscV64, 0, 0)]
    public void OpenFlagsAreNeverGuessed(bool mac, Architecture processor, int noFollow, int directory)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            Assert.Equal(noFollow == 0 ? null : (noFollow, directory), ConfinedDirectory.FlagsFor(mac, processor));
        }
    }

    [Theory]
    [InlineData("scp -t file", "t file")]
    [InlineData("scp -r -p -d -t -- -x", "trpd -x")]
    [InlineData("scp -f 'a b'\\''c'", "f a b'c")]
    [InlineData("scp -v -f \"a \\\"b\\\" $x\"", "f a \"b\" $x")]
    [InlineData("scp -f a\\ b", "f a b")]
    [InlineData("scp -t a b", null)]
    [InlineData("scp -t -f a", null)]
    [InlineData("scp -t", null)]
    [InlineData("scp -S /bin/sh -t a", null)]
    [InlineData("scp file host:", null)]
    [InlineData("scp -t 'open", null)]
    [InlineData("rsync -t a", null)]
    public void OnlyTheServerSideOfAnScpCommandIsRecognised(string command, string? expected)
    {
        ScpCommand? parsed = ScpCommand.TryParse(Encoding.UTF8.GetBytes(command));
        Assert.Equal(expected, parsed is null
            ? null
            : (parsed.Upload ? "t" : "f") + (parsed.Recursive ? "r" : "") + (parsed.Preserve ? "p" : "")
                + (parsed.TargetIsDirectory ? "d" : "") + " " + parsed.Path);
    }

    [Fact]
    public void ARestrictionNeverWidensTheGrant()
    {
        // Absolute on each system: on Windows these get a drive.
        string srv = Path.GetFullPath("/srv"), other = Path.GetFullPath("/other");
        var read = new SshSessionPolicy { Scp = new SshScpGrant(srv) { Read = true } };
        var write = new SshSessionPolicy { Scp = new SshScpGrant(srv) { Write = true } };
        SshScpGrant both = read.Restrict(write).Scp!;
        Assert.False(both.Read || both.Write);
        // Left out or pointed elsewhere, the grant stays and allows nothing: scp commands never turn into ordinary ones.
        Assert.True(read.Restrict(new SshSessionPolicy()).Scp is { Read: false, Write: false });
        Assert.True(read.Restrict(new SshSessionPolicy { Scp = new SshScpGrant(other) { Read = true } }).Scp is { Read: false, Write: false });
        Assert.Null(new SshSessionPolicy().Restrict(read).Scp);
        Assert.True(read.Restrict(SshSessionPolicy.Unrestricted).Scp is { Read: true, Write: false } restricted && restricted.Root == srv);
    }
}

/// <summary>A real <c>scp -O</c> against the built-in server, and our own client where <c>scp</c> cannot misbehave.</summary>
[Collection(nameof(ServerProcessTests))]
public sealed class ServerScpTests : IDisposable
{
    private readonly SshRig _rig = new();
    private readonly string _root;
    private readonly string _outside;
    private readonly string _local;

    public ServerScpTests()
    {
        _root = Directory.CreateDirectory(_rig.PathOf("root")).FullName;
        _outside = Directory.CreateDirectory(_rig.PathOf("outside")).FullName;
        _local = Directory.CreateDirectory(_rig.PathOf("local")).FullName;
        File.WriteAllText(Path.Combine(_outside, "secret"), "secret");
    }

    public void Dispose() => _rig.Dispose();

    private const string Remote = "alice@127.0.0.1:";

    private string Root(string name) => Path.Combine(_root, name);

    private string Local(string name) => Path.Combine(_local, name);

    private Task<SshServerListener> Listen(bool read = true, bool write = true, SshSessionPolicy? policy = null) =>
        SshRig.ListenAsync(_rig.Settings(policy ?? new SshSessionPolicy { Scp = new SshScpGrant(_root) { Read = read, Write = write } }));

    private static void Succeeded(SshRig.Ran ran) => Assert.True(ran.Code == 0, ran.Error + ran.Log);

    private static void Failed(SshRig.Ran ran) => Assert.True(ran.Code != 0, "it succeeded");

    // Every name below a directory, to show that nothing partial or unexpected is left.
    private static string[] Tree(string directory) =>
    [
        .. Directory.EnumerateFileSystemEntries(directory, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 })
            .Select(p => Path.GetRelativePath(directory, p)).Order(StringComparer.Ordinal),
    ];

    [Fact]
    public async Task FilesAndTreesGoBothWays()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        await using SshServerListener listener = await Listen();
        int port = listener.LocalEndPoint.Port;
        byte[] data = RandomNumberGenerator.GetBytes(300_000);
        File.WriteAllBytes(Local("f"), data);
        File.SetUnixFileMode(Local("f"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Directory.CreateDirectory(Local("tree/sub/empty"));
        File.WriteAllBytes(Local("tree/sub/g"), data);
        File.WriteAllText(Local("tree/a b"), "");
        var then = new DateTime(2001, 2, 3, 4, 5, 6, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(Local("tree/sub/g"), then);

        Succeeded(await _rig.ScpAsync(port, Local("f"), Remote));
        Succeeded(await _rig.ScpAsync(port, Local("f"), Remote + "/renamed"));
        Succeeded(await _rig.ScpAsync(port, "-r", "-p", Local("tree"), Remote + "copy"));
        Succeeded(await _rig.ScpAsync(port, "-r", "-p", Local("tree"), Remote + "copy"));
        Assert.Equal(data, File.ReadAllBytes(Root("f")));
        Assert.True(File.GetUnixFileMode(Root("f")).HasFlag(UnixFileMode.UserExecute));
        Assert.Equal(data, File.ReadAllBytes(Root("renamed")));
        Assert.Equal(data, File.ReadAllBytes(Root("copy/sub/g")));
        Assert.Equal(then, File.GetLastWriteTimeUtc(Root("copy/sub/g")));
        Assert.Equal(["copy", "copy/a b", "copy/sub", "copy/sub/empty", "copy/sub/g", "copy/tree", "copy/tree/a b", "copy/tree/sub",
            "copy/tree/sub/empty", "copy/tree/sub/g", "f", "renamed"], Tree(_root));

        Succeeded(await _rig.ScpAsync(port, Remote + "f", Local("back")));
        Succeeded(await _rig.ScpAsync(port, "-r", "-p", Remote + "copy/sub", Local("down")));
        Assert.Equal(data, File.ReadAllBytes(Local("back")));
        Assert.Equal(data, File.ReadAllBytes(Local("down/g")));
        Assert.Equal(then, File.GetLastWriteTimeUtc(Local("down/g")));
        Assert.True(Directory.Exists(Local("down/empty")));
        Failed(await _rig.ScpAsync(port, Remote + "copy", Local("no-r")));
        Failed(await _rig.ScpAsync(port, Remote + "missing", Local("none")));
    }

    // ssh's scp refuses the name "." from any server, so the root itself is asked for over our own client.
    [Fact]
    public async Task TheRootItselfIsSentUnderTheNameDot()
    {
        await using SshServerListener listener = await Listen();
        await using SshConnection connection = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        await using SshSession session = await connection.ExecuteAsync("scp -r -f .");
        await SendAsync(session, "\0");
        var record = new byte[10];
        await session.StandardOutput.ReadExactlyAsync(record).AsTask().WaitAsync(Servers.Patience);
        Assert.StartsWith("D0", Encoding.ASCII.GetString(record));
        Assert.EndsWith(" 0 .\n", Encoding.ASCII.GetString(record));
    }

    [Theory]
    [InlineData("../outside/secret")]
    [InlineData("sub/../../outside/secret")]
    [InlineData("out/secret")]
    [InlineData("link")]
    [InlineData("~/out/secret")]
    public async Task NothingOutsideTheRootIsReadOrWritten(string path)
    {
        Directory.CreateDirectory(Root("sub"));
        Directory.CreateSymbolicLink(Root("out"), _outside);
        File.CreateSymbolicLink(Root("link"), Path.Combine(_outside, "secret"));
        File.WriteAllText(Local("mine"), "mine");
        await using SshServerListener listener = await Listen();
        int port = listener.LocalEndPoint.Port;

        Failed(await _rig.ScpAsync(port, Remote + path, Local("got")));
        Failed(await _rig.ScpAsync(port, Local("mine"), Remote + path));
        Assert.False(File.Exists(Local("got")));
        Assert.Equal("secret", File.ReadAllText(Path.Combine(_outside, "secret")));
        Assert.Equal(["secret"], Tree(_outside));
    }

    [Fact]
    public async Task ATreeWithALinkOrAPipeComesWithoutThem()
    {
        Directory.CreateDirectory(Root("d"));
        File.WriteAllText(Root("d/kept"), "kept");
        Directory.CreateSymbolicLink(Root("d/out"), _outside);
        using (var pipe = System.Diagnostics.Process.Start("mkfifo", [Root("d/pipe")]))
        {
            pipe.WaitForExit();
        }

        await using SshServerListener listener = await Listen();
        SshRig.Ran ran = await _rig.ScpAsync(listener.LocalEndPoint.Port, "-r", Remote + "d", Local("d"));
        Failed(ran);
        Assert.Equal(["kept"], Tree(Local("d")));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task EachDirectionNeedsItsGrant(bool read, bool write)
    {
        File.WriteAllText(Root("theirs"), "theirs");
        File.WriteAllText(Local("mine"), "mine");
        await using SshServerListener listener = await Listen(read, write);
        int port = listener.LocalEndPoint.Port;
        SshRig.Ran down = await _rig.ScpAsync(port, Remote + "theirs", Local("got"));
        SshRig.Ran up = await _rig.ScpAsync(port, Local("mine"), Remote + "put");
        Assert.Equal((read, write), (down.Code == 0, up.Code == 0));
        Assert.Equal((read, write), (File.Exists(Local("got")), File.Exists(Root("put"))));
    }

    [Fact]
    public async Task AForcedCommandIsWhatRuns()
    {
        File.WriteAllText(Root("only"), "only");
        File.WriteAllText(Root("other"), "other");
        await using SshServerListener listener = await Listen(policy: new SshSessionPolicy
        {
            AllowExec = true,
            ForcedCommand = "scp -f only",
            Scp = new SshScpGrant(_root) { Read = true },
        });
        Succeeded(await _rig.ScpAsync(listener.LocalEndPoint.Port, Remote + "only", Local("only")));
        Failed(await _rig.ScpAsync(listener.LocalEndPoint.Port, Remote + "other", Local("other")));
        Assert.False(File.Exists(Local("other")));
    }

    // What a client that stops, or changes the tree as it goes, looks like on the wire.
    private static async Task SendAsync(SshSession session, string text)
    {
        await session.StandardInput.WriteAsync(Encoding.UTF8.GetBytes(text));
        await session.StandardInput.FlushAsync();
    }

    private static async Task AnsweredAsync(SshSession session)
    {
        var status = new byte[1];
        await session.StandardOutput.ReadExactlyAsync(status).AsTask().WaitAsync(Servers.Patience);
        Assert.Equal(0, status[0]);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AnUploadCutShortLeavesNothing(bool tree, bool lost)
    {
        await using SshServerListener listener = await Listen();
        File.WriteAllText(Root("file"), "old");
        SshConnection connection = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        await using (connection)
        {
            SshSession session = await connection.ExecuteAsync(tree ? "scp -r -t ." : "scp -t file");
            await AnsweredAsync(session);
            if (tree)
            {
                await SendAsync(session, "D0755 0 new\n");
                await AnsweredAsync(session);
                await SendAsync(session, "D0755 0 deeper\n");
                await AnsweredAsync(session);
            }

            await SendAsync(session, "C0644 1000 file\n");
            await AnsweredAsync(session);
            await SendAsync(session, "part of it");
            await SshRig.Until(() => Tree(_root).Any(n => n.EndsWith(".part", StringComparison.Ordinal)), "the partial file");
            if (!lost)
            {
                await session.DisposeAsync();
            }
        }

        await SshRig.Until(() => Tree(_root).SequenceEqual(["file"]), "the partial upload to be removed");
        Assert.Equal("old", File.ReadAllText(Root("file")));
    }

    [Fact]
    public async Task ADirectorySwappedForALinkDuringAnUploadDoesNotLeadOut()
    {
        Directory.CreateDirectory(Root("d"));
        await using SshServerListener listener = await Listen();
        await using SshConnection connection = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        await using SshSession session = await connection.ExecuteAsync("scp -r -t .");
        await AnsweredAsync(session);
        await SendAsync(session, "D0755 0 d\n");
        await AnsweredAsync(session);
        Directory.Move(Root("d"), Root("moved"));
        Directory.CreateSymbolicLink(Root("d"), _outside);
        await SendAsync(session, "C0644 1 secret\n");
        await AnsweredAsync(session);
        await SendAsync(session, "x\0");
        await AnsweredAsync(session);
        Assert.Equal("secret", File.ReadAllText(Path.Combine(_outside, "secret")));
        Assert.Equal("x", File.ReadAllText(Root("moved/secret")));
    }

    [Theory]
    [InlineData("C0644 1 ../escape\n")]
    [InlineData("C0644 1 a/b\n")]
    [InlineData("D0755 0 ..\n")]
    [InlineData("E\n")]
    [InlineData("nonsense\n")]
    public async Task ARecordThatIsNotServedEndsTheUpload(string record)
    {
        await using SshServerListener listener = await Listen();
        await using SshConnection connection = await _rig.ConnectAsync(listener.LocalEndPoint.Port);
        await using SshSession session = await connection.ExecuteAsync("scp -r -t .");
        await AnsweredAsync(session);
        await SendAsync(session, record);
        Assert.Equal(1, (await session.WaitForExitAsync().WaitAsync(Servers.Patience)).Status);
        Assert.Empty(Tree(_root));
    }
}
