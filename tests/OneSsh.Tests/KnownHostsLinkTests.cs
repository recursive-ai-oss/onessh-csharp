using System.Diagnostics;
using RecursiveAI.OneSsh.Client;
using OneSsh.Tests;

namespace RecursiveAI.OneSsh.Tests;

public sealed class KnownHostsLinkTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("onessh-links-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string PathOf(string name) => Path.Combine(_directory, name);

    [Fact]
    public async Task AWriteFollowsOnesOwnLink()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Making a link needs a privilege there.");
        File.WriteAllText(PathOf("kept"), "");
        File.CreateSymbolicLink(PathOf("known_hosts"), "kept");

        await SshKnownHosts.AddAsync(PathOf("known_hosts"), "host", 22, TestHostKey.Ed25519Key().PublicKey);

        Assert.NotNull(new FileInfo(PathOf("known_hosts")).LinkTarget);
        Assert.StartsWith("host ssh-ed25519 ", File.ReadAllText(PathOf("kept")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AWriteGoesWhereTheReadGoesThroughLinkedFolders()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Making a link needs a privilege there.");

        // As a dotfiles folder does it: ssh -> dotfiles/ssh, and in it known_hosts -> ../shared/hosts.
        Directory.CreateDirectory(PathOf("dotfiles/ssh"));
        Directory.CreateDirectory(PathOf("dotfiles/shared"));
        File.WriteAllText(PathOf("dotfiles/shared/hosts"), "");
        Directory.CreateSymbolicLink(PathOf("ssh"), "dotfiles/ssh");
        File.CreateSymbolicLink(PathOf("dotfiles/ssh/known_hosts"), "../shared/hosts");

        await SshKnownHosts.AddAsync(PathOf("ssh/known_hosts"), "host", 22, TestHostKey.Ed25519Key().PublicKey);

        Assert.StartsWith("host ssh-ed25519 ", File.ReadAllText(PathOf("ssh/known_hosts")), StringComparison.Ordinal);
        Assert.False(Directory.Exists(PathOf("shared")));
    }

    [Theory]
    [InlineData("known_hosts")]
    [InlineData("between")]
    [InlineData("folder")]
    public async Task AWriteDoesNotFollowAnotherUsersLink(string theirs)
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Needs a user namespace to make a link that belongs to someone else.");
        File.WriteAllText(PathOf("kept"), "");
        File.CreateSymbolicLink(PathOf("between"), "kept");
        File.CreateSymbolicLink(PathOf("known_hosts"), "between");
        Directory.CreateSymbolicLink(PathOf("folder"), ".");
        GiveAway(PathOf(theirs));
        string path = PathOf(theirs == "folder" ? "folder/known_hosts" : "known_hosts");

        await Assert.ThrowsAsync<IOException>(
            () => SshKnownHosts.AddAsync(path, "host", 22, TestHostKey.Ed25519Key().PublicKey));

        Assert.Equal("", File.ReadAllText(PathOf("kept")));
    }

    // To a subordinate user of this one, who is somebody else as far as the file system goes.
    private static void GiveAway(string link)
    {
        var start = new ProcessStartInfo("unshare", ["--user", "--map-root-user", "--map-auto", "chown", "-h", "1:1", link])
        {
            RedirectStandardError = true,
        };
        using Process? process = File.Exists("/usr/bin/unshare") ? Process.Start(start) : null;
        process?.WaitForExit();
        Assert.SkipUnless(process is { ExitCode: 0 }, "No user namespaces with subordinate users here.");
    }
}
