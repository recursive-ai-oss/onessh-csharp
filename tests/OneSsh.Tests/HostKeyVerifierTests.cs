using System.Threading;
using System.Collections.Immutable;
using System.Security.AccessControl;
using System.Security.Principal;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using static OneSsh.Tests.KnownHostsFixtures;

namespace OneSsh.Tests;

public sealed class HostKeyVerifierTests
{
    private static readonly SshPublicKey Key = TestSigner.NewKey();
    private static readonly SshPublicKey Other = TestSigner.NewKey();
    private static readonly TestSigner Authority = new();
    private static readonly TestSigner Stranger = new();

    public static TheoryData<string, SshCertificate> BadCertificates => new()
    {
        { "expired", Authority.Certify(Key, before: 1500) },
        { "not yet valid", Authority.Certify(Key, after: 1501) },
        { "principals", Authority.Certify(Key, principals: []) },
        { "principals", Authority.Certify(Key, principals: ["other.example"]) },
        { "principals", Authority.Certify(Key, principals: ["Host.Example"]) },
        { "principals", Authority.Certify(Key, principals: ["[host.example]:22"]) },
        { "critical option", Authority.Certify(Key, criticalOption: "x@example.com") },
        { "not a host", Authority.Certify(Key, type: 1) },
        { "signature does not verify", Authority.Certify(Key, breakSignature: true) },
        { "another key", Authority.Certify(Other) },
    };

    [Theory]
    [MemberData(nameof(BadCertificates))]
    public void ABadCertificateNeverFallsBackToThePlainKey(string reason, SshCertificate certificate)
    {
        using var directory = new TempDirectory();
        string path = directory.Write("kh", $"host.example {Line(Key)}\n@cert-authority * {Line(Authority.Public)}\n");
        SshHostKeyContext context = Context(Key, certificate: certificate);
        SshHostKeyDecision decision = SshHostKeyVerifiers.KnownHosts(path).Verify(context);
        Assert.Equal(SshHostKeyStatus.Mismatch, decision.Status);
        Assert.Contains(reason, decision.CertificateProblem);
        Assert.Contains(path + ":2", decision.TrustedEntry);
        Assert.Equal(SshHostKeyStatus.Mismatch, SshHostKeyVerifiers.CertificateAuthorities(Authority.Public).Verify(context).Status);
        Assert.Equal(SshHostKeyStatus.Mismatch, SshHostKeyVerifiers.AcceptNew(path).Verify(context).Status);
    }

    [Fact]
    public void AGoodCertificateIsTrustedAndAnotherAuthorityIsNot()
    {
        using var directory = new TempDirectory();
        string path = directory.Write("kh", $"@cert-authority *.example {Line(Authority.Public)}\n");
        ISshHostKeyVerifier files = SshHostKeyVerifiers.KnownHosts(path);
        ISshHostKeyVerifier pinned = SshHostKeyVerifiers.CertificateAuthorities(Authority.Public);
        SshCertificate good = Authority.Certify(Key, principals: ["nope", "*.example"]);
        foreach (ISshHostKeyVerifier verifier in new[] { files, pinned })
        {
            Assert.Equal(SshHostKeyStatus.Trusted, verifier.Verify(Context(Key, certificate: good)).Status);
            Assert.Equal(SshHostKeyStatus.Trusted, verifier.Verify(Context(Key, "HOST.example", 2222, good)).Status);
        }

        SshHostKeyContext foreign = Context(Key, certificate: Stranger.Certify(Key));
        Assert.Equal(SshHostKeyStatus.Mismatch, files.Verify(foreign).Status);
        Assert.Equal(SshHostKeyStatus.Unknown, pinned.Verify(foreign).Status);

        SshHostKeyContext disallowed = Context(Key, certificate: good) with { CertificateAuthorityAlgorithms = ["ssh-ed25519"] };
        Assert.Equal(SshHostKeyStatus.Mismatch, files.Verify(disallowed).Status);
    }

    [Fact]
    public void APlainKeyWhereAnAuthorityIsTrustedIsUnknownAndNotRecorded()
    {
        using var directory = new TempDirectory();
        string content = $"@cert-authority * {Line(Authority.Public)}\n";
        string path = directory.Write("kh", content);
        SshHostKeyContext context = Context(Key);
        SshHostKeyDecision decision = SshHostKeyVerifiers.AcceptNew(path).Verify(context);
        Assert.Equal(SshHostKeyStatus.Unknown, decision.Status);
        Assert.Contains("no certificate", decision.ToException(context)!.Message);
        Assert.Equal(content, File.ReadAllText(path));
    }

    [Fact]
    public void ACertificateWithoutAnAuthorityEntryIsJudgedAsItsPlainKey()
    {
        using var directory = new TempDirectory();
        SshHostKeyContext context = Context(Key, certificate: Stranger.Certify(Key, before: 1));
        Assert.Equal(SshHostKeyStatus.Trusted,
            SshHostKeyVerifiers.KnownHosts(directory.Write("kh", $"host.example {Line(Key)}\n")).Verify(context).Status);
        string path = directory.File("new");
        Assert.Equal(SshHostKeyStatus.Trusted, SshHostKeyVerifiers.AcceptNew(path).Verify(context).Status);
        Assert.Equal($"host.example {Line(Key)}\n", File.ReadAllText(path));
    }

    [Fact]
    public void ARevokedAuthorityIsRefused()
    {
        using var directory = new TempDirectory();
        string path = directory.Write("kh", $"@cert-authority * {Line(Authority.Public)}\n@revoked * {Line(Authority.Public)}\n");
        SshHostKeyContext context = Context(Key, certificate: Authority.Certify(Key));
        Assert.Equal(SshHostKeyStatus.Revoked, SshHostKeyVerifiers.KnownHosts(path).Verify(context).Status);
        Assert.Equal(SshHostKeyStatus.Revoked,
            SshHostKeyVerifiers.Combine(SshHostKeyVerifiers.CertificateAuthorities(Authority.Public), SshHostKeyVerifiers.KnownHosts(path))
                .Verify(context).Status);
    }

    [Fact]
    public void ACertificateSignedBySshKeygenIsAccepted()
    {
        using var directory = new TempDirectory();
        SshKeygen("-q", "-t", "ed25519", "-N", "", "-C", "test-ca", "-f", directory.File("ca"));
        SshKeygen("-q", "-t", "ed25519", "-N", "", "-C", "test-host", "-f", directory.File("host"));
        SshKeygen("-q", "-s", directory.File("ca"), "-I", "test", "-h", "-n", "host.example", directory.File("host.pub"));
        SshCertificate certificate = SshCertificate.ParseLine(File.ReadAllText(directory.File("host-cert.pub")));
        string path = directory.Write("kh", $"@cert-authority host.example {File.ReadAllText(directory.File("ca.pub"))}");
        var context = new SshHostKeyContext("host.example", 22, certificate.PublicKey, certificate);
        Assert.Equal(SshHostKeyStatus.Trusted, SshHostKeyVerifiers.KnownHosts(path).Verify(context).Status);
    }

    [Fact]
    public void PinsAndCombinations()
    {
        ISshHostKeyVerifier pin = SshHostKeyVerifiers.Fingerprint(Key.Fingerprint);
        Assert.Equal(SshHostKeyStatus.Trusted, pin.Verify(Context(Key)).Status);
        Assert.Equal(SshHostKeyStatus.Mismatch, pin.Verify(Context(Other)).Status);
        Assert.Equal(SshHostKeyStatus.Trusted, SshHostKeyVerifiers.PublicKey(Key).Verify(Context(Key)).Status);
        Assert.Throws<ArgumentException>(() => SshHostKeyVerifiers.Fingerprint("MD5:00:11"));
        Assert.Throws<ArgumentException>(() => SshHostKeyVerifiers.Fingerprint("SHA256:abc"));
        Assert.Throws<ArgumentException>(() => SshHostKeyVerifiers.Combine());
        Assert.Throws<ArgumentException>(() => SshHostKeyVerifiers.CertificateAuthorities());

        ISshHostKeyVerifier either = SshHostKeyVerifiers.Combine(pin, SshHostKeyVerifiers.PublicKey(Other));
        Assert.Equal(SshHostKeyStatus.Trusted, either.Verify(Context(Other)).Status);
        Assert.Equal(SshHostKeyStatus.Mismatch, either.Verify(Context(TestSigner.NewKey())).Status);

        ISshHostKeyVerifier refusing = SshHostKeyVerifiers.Callback((_, _) => new(new SshHostKeyDecision(SshHostKeyStatus.Revoked)));
        ISshHostKeyVerifier nonsense = SshHostKeyVerifiers.Callback((_, _) => new(new SshHostKeyDecision((SshHostKeyStatus)99)));
        ISshHostKeyVerifier any = SshHostKeyVerifiers.AcceptAnyInsecure();
        Assert.Equal(SshHostKeyStatus.Revoked, SshHostKeyVerifiers.Combine(any, refusing).Verify(Context(Key)).Status);
        SshHostKeyDecision strange = SshHostKeyVerifiers.Combine(any, nonsense).Verify(Context(Key));
        Assert.NotEqual(SshHostKeyStatus.Trusted, strange.Status);
        Assert.NotNull(strange.ToException(Context(Key)));
    }

    [Fact]
    public void AcceptNewRecordsNothingWhenACombinedVerifierRefuses()
    {
        using var directory = new TempDirectory();
        string path = directory.File("kh");
        ISshHostKeyVerifier combined = SshHostKeyVerifiers.Combine(SshHostKeyVerifiers.AcceptNew(path), SshHostKeyVerifiers.Fingerprint(Key.Fingerprint));
        Assert.Equal(SshHostKeyStatus.Mismatch, combined.Verify(Context(Other)).Status);
        Assert.False(File.Exists(path));

        // A key something else vouches for is not recorded; one trusted on first use is.
        Assert.Equal(SshHostKeyStatus.Trusted, combined.Verify(Context(Key)).Status);
        ISshHostKeyVerifier certified = SshHostKeyVerifiers.Combine(SshHostKeyVerifiers.CertificateAuthorities(Authority.Public), SshHostKeyVerifiers.AcceptNew(path));
        Assert.Equal(SshHostKeyStatus.Trusted, certified.Verify(Context(Key, certificate: Authority.Certify(Key))).Status);
        Assert.False(File.Exists(path));
        Assert.Equal(SshHostKeyStatus.Trusted, certified.Verify(Context(Key)).Status);
        Assert.Single(File.ReadAllLines(path));
    }

    [Fact]
    public void AcceptNewRecordsOnlyANewHostWithPrivatePermissions()
    {
        using var directory = new TempDirectory();
        string path = directory.File("ssh/known_hosts");
        ISshHostKeyVerifier verifier = SshHostKeyVerifiers.AcceptNew(path);
        Assert.Equal(SshHostKeyStatus.Trusted, verifier.Verify(Context(Key, "Host.Example", 2222)).Status);
        Assert.Equal($"[host.example]:2222 {Line(Key)}\n", File.ReadAllText(path));
        Assert.Equal(SshHostKeyStatus.Mismatch, verifier.Verify(Context(Other, "host.example", 2222)).Status);
        Assert.Single(File.ReadAllLines(path));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(directory.File("ssh")));
        }
    }

    [Theory]
    [InlineData("*")]
    [InlineData("a,b")]
    [InlineData("a b")]
    [InlineData("a\nb")]
    [InlineData("#a")]
    public async Task AHostNameThatWouldChangeTheFileIsNeverWritten(string host)
    {
        using var directory = new TempDirectory();
        string path = directory.File("kh");
        Assert.Equal(SshHostKeyStatus.Unknown, SshHostKeyVerifiers.AcceptNew(path).Verify(Context(Key, host)).Status);
        await Assert.ThrowsAsync<ArgumentException>(() => SshKnownHosts.AddAsync(path, host, 22, Key));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task WritingKeepsContentPermissionsAndSymbolicLinks()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix permissions and links");
            return;
        }

        using var directory = new TempDirectory();
        byte[] original = [.. "# caf"u8, 0xe9, .. "\r\nno newline at the end"u8];
        string target = directory.File("real");
        File.WriteAllBytes(target, original);
        UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite;
        File.SetUnixFileMode(target, mode);
        string link = directory.File("link");
        File.CreateSymbolicLink(link, target);

        await SshKnownHosts.AddAsync(link, "host.example", 22, Key);

        Assert.Equal(target, new FileInfo(link).LinkTarget);
        Assert.Equal(mode, File.GetUnixFileMode(target));
        byte[] expected = [.. original, .. System.Text.Encoding.UTF8.GetBytes($"\nhost.example {Line(Key)}\n")];
        Assert.Equal(expected, File.ReadAllBytes(target));
        Assert.Empty(Directory.GetFiles(directory.Path, "*.tmp-*"));

        await SshKnownHosts.AddAsync("/dev/null", "host.example", 22, Key);
        Assert.Equal(SshHostKeyStatus.Trusted, SshHostKeyVerifiers.AcceptNew("/dev/null").Verify(Context(Key)).Status);
    }

    [Fact]
    public async Task ConcurrentWritersLoseNothingAndReadersSeeWholeLines()
    {
        using var directory = new TempDirectory();
        string path = directory.File("kh");
        using var done = new CancellationTokenSource();
        // Our own reader: what a verifier sees while others write.
        Task reader = Task.Run(() =>
        {
            int lines = 0;
            while (!done.IsCancellationRequested)
            {
                byte[] content = KnownHostsFile.Read(path);
                Assert.True(content.Length == 0 || content[^1] == (byte)'\n');
                int now = content.AsSpan().Count((byte)'\n');
                Assert.True(now >= lines, $"a reader saw {now} lines after {lines}");
                lines = now;
            }
        });

        await Task.WhenAll(Enumerable.Range(0, 40).Select(i => Task.Run(() => SshKnownHosts.AddAsync(path, $"h{i}", 22, Key))));
        done.Cancel();
        await reader;
        Assert.Equal(40, SshKnownHosts.Read(path).Select(e => e.Hosts).Distinct().Count());
    }

    [Fact]
    public async Task AWriteWaitsForAnotherProgramThatHasTheFileOpen()
    {
        using var directory = new TempDirectory();
        string path = directory.Write("kh", $"first.example {Line(Key)}\n");
        Task write;

        // Read sharing only, as most programs open a file: Windows then refuses to replace it until it is closed.
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            write = SshKnownHosts.AddAsync(path, "second.example", 22, Key);
            await Task.Delay(300);
        }

        await write;
        Assert.Equal(2, SshKnownHosts.Read(path).Count);
    }

    // An administrator's lock file beside a shared known_hosts: we may see it but not take it.
    [Fact]
    public async Task ALockThatCannotBeTakenNeverMakesAFileReadAsEmpty()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Only Windows readers take the lock.");
            return; // tells the platform analyzer
        }

        using var directory = new TempDirectory();
        string path = directory.File("kh");
        var lockFile = new FileInfo(directory.Write("kh.lock", ""));
        using var user = WindowsIdentity.GetCurrent();
        var denied = new FileSystemAccessRule(user.User!, FileSystemRights.ReadData, AccessControlType.Deny);
        FileSecurity security = lockFile.GetAccessControl();
        security.AddAccessRule(denied);
        lockFile.SetAccessControl(security);
        try
        {
            Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllBytes(lockFile.FullName));

            // No file and a lock: it may be in the middle of being replaced, so this ends in an error, not in no content.
            await Assert.ThrowsAsync<IOException>(() => Task.Run(() => KnownHostsFile.Read(path)).WaitAsync(TimeSpan.FromSeconds(60)));

            directory.Write("kh", $"host.example {Line(Key)}\n");
            Assert.NotEmpty(KnownHostsFile.Read(path));
        }
        finally
        {
            security.RemoveAccessRule(denied);
            lockFile.SetAccessControl(security);
        }
    }

    [Fact]
    public async Task OfTwoFirstConnectionsWithDifferentKeysOneIsRefused()
    {
        using var directory = new TempDirectory();
        for (int i = 0; i < 10; i++)
        {
            ISshHostKeyVerifier verifier = SshHostKeyVerifiers.AcceptNew(directory.File($"kh{i}"));
            SshHostKeyDecision[] decisions = await Task.WhenAll(new[] { Key, Other }
                .Select(k => Task.Run(async () => await verifier.VerifyAsync(Context(k), default))));
            Assert.Single(decisions, d => d.Status == SshHostKeyStatus.Trusted);
            Assert.Single(decisions, d => d.Status == SshHostKeyStatus.Mismatch);
        }
    }

    [Fact]
    public void AlgorithmsOfKeysOnFileComeFirst()
    {
        using var directory = new TempDirectory();
        ImmutableArray<string> offered = SshAlgorithms.Default(SshRole.Client).HostKey;
        string rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAIQDCxj2nO1mNPM0bK+S3dlc2JpjBhXTsSfVDoENSuY0mCw==";
        ISshHostKeyVerifier verifier = SshHostKeyVerifiers.KnownHosts(directory.Write("kh", $"host.example {rsa}\nca.example {Line(Key)}\n@cert-authority ca.example {Line(Key)}\n"));

        ImmutableArray<string> order = SshHostKeyVerifiers.OrderHostKeyAlgorithms(verifier, "host.example", 22, offered);
        Assert.Equal(offered.Length, order.Length);
        Assert.Equal(["rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com", "rsa-sha2-512", "rsa-sha2-256"], order.Take(4));
        Assert.Equal(order, SshHostKeyVerifiers.OrderHostKeyAlgorithms(verifier, "host.example", 2222, offered));
        Assert.Equal(offered, SshHostKeyVerifiers.OrderHostKeyAlgorithms(verifier, "new.example", 22, offered));

        order = SshHostKeyVerifiers.OrderHostKeyAlgorithms(verifier, "ca.example", 22, offered);
        Assert.All(order.Take(offered.Count(a => a.Contains("-cert-"))), a => Assert.Contains("-cert-", a));
        Assert.Contains("ecdsa-sha2-nistp256", order.Take(order.IndexOf("ssh-ed25519") is var i && i < 0 ? order.Length : i));
    }

    [Fact]
    public void RotationReplacesKeysTheServerNoLongerHas()
    {
        SshPublicKey next = TestSigner.NewKey();
        SshHostKeyUpdate Plan(string file, params SshPublicKey[] proven) => SshHostKeyRotation.Plan(
            SshKnownHosts.Parse("kh", System.Text.Encoding.UTF8.GetBytes(file)), "host.example", 22, Key, proven);

        string own = $"host.example {Line(Key)}\n";
        string old = $"host.example {Line(Other)}\n";
        SshHostKeyUpdate update = Plan(own + old, Key, next, next);
        Assert.Equal([next], update.Add);
        Assert.Equal(2, Assert.Single(update.Remove).LineNumber);
        Assert.True(Plan(own, Key).IsEmpty);
        Assert.Empty(Plan(own + "host.example ssh-future AAAACnNzaC1mdXR1cmUAAAAA\n", Key, next).Remove);
        Assert.Equal([next], Plan($"host.example,alias {Line(Key)}\n", Key, next).Add);

        Assert.True(Plan(own, next).IsEmpty); // The key that vouched is not among the proven ones.
        Assert.True(Plan(old, Key, next).IsEmpty); // It was not on file.
        Assert.True(Plan(own + $"* {Line(Other)}\n", Key, next).IsEmpty);
        Assert.True(Plan(own + $"@cert-authority * {Line(Other)}\n", Key, next).IsEmpty);
        Assert.True(Plan(own + $"@revoked elsewhere {Line(next)}\n", Key, next).IsEmpty);
        Assert.True(Plan(own + $"elsewhere {Line(next)}\n", Key, next).IsEmpty);
        Assert.True(Plan(own + old + $"elsewhere {Line(Other)}\n", Key, next).IsEmpty);
        Assert.True(Plan(own + $"host.example,alias {Line(Other)}\n", Key, next).IsEmpty);
        Assert.True(Plan(own, [Key, .. Enumerable.Range(0, 64).Select(_ => next)]).IsEmpty);
    }

    [Fact]
    public async Task AcceptNewAppliesRotationAndStrictCheckingDoesNotWrite()
    {
        using var directory = new TempDirectory();
        SshPublicKey next = TestSigner.NewKey();
        byte[] content = SshKnownHosts.Append(SshKnownHosts.Append("# keep\n"u8.ToArray(), "host.example", 22, Key, true), "host.example", 22, Other, true);
        string path = directory.File("kh");
        File.WriteAllBytes(path, content);

        await SshHostKeyVerifiers.KnownHosts(path).UpdateHostKeysAsync(Context(Key), [Key, next], default);
        Assert.Equal(content, File.ReadAllBytes(path));

        await SshHostKeyVerifiers.AcceptNew(path).UpdateHostKeysAsync(Context(Key), [Key, next], default);
        Assert.StartsWith("# keep\n", File.ReadAllText(path));
        IReadOnlyList<SshKnownHostEntry> entries = SshKnownHosts.Read(path);
        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.True(e.IsHashed && e.Matches("host.example", 22)));
        Assert.Equal(next.Blob.ToArray(), entries[1].KeyBlob.ToArray());
    }

    // The file written may be named again among the files that are only read; a writer must not wait for its own lock.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFileListedTwiceIsRecordedAndRotated(bool throughALink)
    {
        using var directory = new TempDirectory();
        string path = directory.Write("kh", "# keep\n");
        string again = path;
        if (throughALink)
        {
            again = directory.File("link");
            try
            {
                File.CreateSymbolicLink(again, path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Assert.Skip("This account cannot make symbolic links.");
            }
        }

        ISshHostKeyVerifier first = SshHostKeyVerifiers.AcceptNewFrom([path, again], [again], false, true);
        Assert.Equal(SshHostKeyStatus.Trusted, (await first.VerifyAsync(Context(Key), default)).Status);
        Assert.Single(SshKnownHosts.Read(path));

        SshPublicKey next = TestSigner.NewKey();
        await SshHostKeyVerifiers.KnownHostsUpdating(path, again).UpdateHostKeysAsync(Context(Key), [Key, next], default);
        Assert.Equal(2, SshKnownHosts.Read(path).Count);
    }
}
