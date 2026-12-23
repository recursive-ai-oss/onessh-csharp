using System.Linq;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Cli;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>What one login attempt allocates for the files it consults. Anyone can cause an attempt, many at once.</summary>
public sealed class AttemptCostTests : IDisposable
{
    private const int MiB = 1024 * 1024;

    private readonly string _directory = Directory.CreateTempSubdirectory("onessh-cost-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Comments(int bytes)
    {
        string path = Path.Combine(_directory, "file");
        string line = "#" + new string('x', 1022) + "\n";
        File.WriteAllText(path, string.Concat(Enumerable.Repeat(line, bytes / line.Length)));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return path;
    }

    [Fact]
    public void TheOwnershipCheckHoldsNoCopyOfTheFile()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Owners and modes are checked on Linux and macOS.");
        string path = Comments(16 * MiB);
        long least = long.MaxValue;
        for (int round = 0; round < 3; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            Assert.Null(TrustedFile.Problem(path, _directory, TrustedFile.UserId, out _, maxBytes: 32 * MiB));
            least = Math.Min(least, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        Assert.InRange(least, 0, MiB);
    }

    [Fact]
    public async Task AnAttemptAgainstAuthorizedKeysHoldsNoCopyOfTheFile()
    {
        ISshAuthenticator keys = SshAuthenticators.AuthorizedKeys(Comments(3 * MiB));
        using ISigningKey key = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
        var attempt = new SshPublicKeyAttempt(
            "alice", new byte[32], SshPublicKey.FromPublicKeyInfo(key.PublicKey), null, "ssh-ed25519", isSignatureVerified: false);
        await keys.AuthenticateAsync(attempt, default);

        // The whole process is counted, since the read hops threads: the best of several rounds is the attempt's own.
        long least = long.MaxValue;
        for (int round = 0; round < 10; round++)
        {
            long before = GC.GetTotalAllocatedBytes(precise: true);
            Assert.IsNotType<SshAuthenticationAccepted>(await keys.AuthenticateAsync(attempt, default));
            least = Math.Min(least, GC.GetTotalAllocatedBytes(precise: true) - before);
        }

        Assert.InRange(least, 0, MiB);
    }

    [Fact]
    public void AListSeenForTheFirstTimeByManyAtOnceIsReadByOne()
    {
        const int Callers = 8;
        const int Size = 16 * MiB;
        var file = new RevocationFile(Comments(Size));
        long allocated = 0;
        using var together = new Barrier(Callers);
        Thread[] callers = [.. Enumerable.Range(0, Callers).Select(_ => new Thread(() =>
        {
            together.SignalAndWait();
            long before = GC.GetAllocatedBytesForCurrentThread();
            file.Load();
            Interlocked.Add(ref allocated, GC.GetAllocatedBytesForCurrentThread() - before);
        }))];
        foreach (Thread caller in callers)
        {
            caller.Start();
        }

        foreach (Thread caller in callers)
        {
            caller.Join();
        }

        // One reading and parsing is under ten times the file; eight readings would add eight times it at the least.
        Assert.Equal(1, file.Parses);
        Assert.InRange(allocated, 0, 10L * Size);
    }
}
