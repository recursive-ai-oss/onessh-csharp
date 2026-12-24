using System.Collections.Immutable;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

public sealed class RevocationTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("onessh-revoked-").FullName;
    private readonly ISigningKey _ca = NewKey();
    private readonly ISigningKey _user = NewKey();
    private readonly ISigningKey _other = NewKey();

    public void Dispose()
    {
        _ca.Dispose();
        _user.Dispose();
        _other.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private static ISigningKey NewKey() => PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);

    private static SshPublicKey Public(ISigningKey key) => SshPublicKey.FromPublicKeyInfo(key.PublicKey);

    private static string Line(ISigningKey key) => $"{Public(key).TypeName} {Convert.ToBase64String(Public(key).Blob.Span)}";

    private SshCertificate Certificate(ulong serial = 7, string keyId = "alice's laptop")
    {
        var builder = new SshCertificateBuilder(Public(_user), SshCertificateType.User) { Serial = serial, KeyId = keyId, NeverExpires = true };
        builder.Principals.Add("alice");
        return builder.Sign(_ca);
    }

    // Renamed into place, as the documentation asks.
    private string Write(byte[] content, string name = "revoked")
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllBytes(path + ".new", content);
        File.Move(path + ".new", path, overwrite: true);
        return path;
    }

    private string Write(string content) => Write(System.Text.Encoding.UTF8.GetBytes(content));

    private static byte[] Krl(Action<SshKrlBuilder> revoke)
    {
        var builder = new SshKrlBuilder();
        revoke(builder);
        return builder.Build().Encoded.ToArray();
    }

    [Theory]
    [InlineData("key")]
    [InlineData("authority")]
    [InlineData("serial")]
    [InlineData("key id")]
    [InlineData("sha256")]
    public void AListRevokesACertificateInEveryWayItCan(string way)
    {
        SshCertificate certificate = Certificate();
        string path = Write(Krl(krl => _ = way switch
        {
            "key" => krl.RevokeKey(Public(_user)),
            "authority" => krl.RevokeKey(Public(_ca)),
            "serial" => krl.RevokeSerial(Public(_ca), 7),
            "key id" => krl.RevokeKeyId(Public(_ca), "alice's laptop"),
            _ => krl.RevokeKeySha256(Public(_user)),
        }));

        RevocationList list = new RevocationFile(path).Load();

        Assert.Equal(path, list.Find(Public(_user), certificate));
        Assert.Null(list.Find(Public(_other), null));
    }

    [Fact]
    public void AReplacementWithTheSameLengthAndTimeIsSeen()
    {
        DateTime written = DateTime.UtcNow.AddHours(-1);
        string path = Write(Line(_other) + "\n");
        File.SetLastWriteTimeUtc(path, written);
        var clock = new Clock();
        var file = new RevocationFile(path, clock);
        Assert.Null(file.Load().Find(Public(_user), null));

        // As a copy that keeps times does it. Only Linux tells that this is another file.
        File.WriteAllText(path + ".new", Line(_user) + "\n");
        File.SetLastWriteTimeUtc(path + ".new", written);
        File.Move(path + ".new", path, overwrite: true);
        if (!OperatingSystem.IsLinux())
        {
            clock.Advance(RevocationFile.Reuse);
        }

        Assert.Equal(path + ":1", file.Load().Find(Public(_user), null));
    }

    [Fact]
    public void AReplacementWithAnotherTimeOrLengthIsSeenAtTheNextLook()
    {
        string path = Write(Line(_other) + "\n");
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddHours(-2));
        var file = new RevocationFile(path, new Clock());
        Assert.Null(file.Load().Find(Public(_user), null));

        File.WriteAllText(path + ".new", Line(_user) + "\n");
        File.SetLastWriteTimeUtc(path + ".new", DateTime.UtcNow.AddHours(-1));
        File.Move(path + ".new", path, overwrite: true);
        Assert.NotNull(file.Load().Find(Public(_user), null));

        File.AppendAllText(path, Line(_other) + "\n");
        Assert.NotNull(file.Load().Find(Public(_other), null));
    }

    [Fact]
    public void ARewriteThatKeepsLengthAndTimeCountsWithinASecond()
    {
        DateTime written = DateTime.UtcNow.AddHours(-1);
        string path = Write(Line(_other) + "\n");
        File.SetLastWriteTimeUtc(path, written);
        var clock = new Clock();
        var file = new RevocationFile(path, clock);
        Assert.Null(file.Load().Find(Public(_user), null));

        File.WriteAllText(path, Line(_user) + "\n");
        File.SetLastWriteTimeUtc(path, written);
        clock.Advance(RevocationFile.Reuse - TimeSpan.FromMilliseconds(1));
        Assert.Null(file.Load().Find(Public(_user), null));
        Assert.Equal(1, file.Comparisons);

        clock.Advance(TimeSpan.FromMilliseconds(1));
        Assert.NotNull(file.Load().Find(Public(_user), null));
        Assert.Equal(2, file.Comparisons);
    }

    // No time passes on the clock in these, so the list in memory is as recent as can be.
    [Theory]
    [InlineData("missing")]
    [InlineData("unreadable")]
    [InlineData("a directory")]
    [InlineData("malformed")]
    [InlineData("cut short")]
    [InlineData("too large")]
    public void AFailureRefusesThoughAListIsInMemory(string how)
    {
        Assert.SkipWhen(how == "unreadable" && (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess),
            "Needs file modes that bind this process.");
        string path = Write(Krl(krl => krl.RevokeKey(Public(_other))));
        var file = new RevocationFile(path, new Clock());
        Assert.Null(file.Load().Find(Public(_user), null));

        switch (how)
        {
            case "missing":
                File.Delete(path);
                break;
            case "unreadable" when !OperatingSystem.IsWindows():
                File.SetUnixFileMode(path, UnixFileMode.None);
                break;
            case "a directory":
                File.Delete(path);
                Directory.CreateDirectory(path);
                break;
            case "malformed":
                Write("not a key\n");
                break;
            case "cut short":
                Write(File.ReadAllBytes(path)[..^3]);
                break;
            default:
                using (var stream = new FileStream(path, FileMode.Open))
                {
                    stream.SetLength(RevocationFile.MaxBytes + 1L);
                }

                break;
        }

        Assert.Throws<RevocationFileException>(file.Load);
        Assert.Throws<RevocationFileException>(file.Load);
    }

    [Fact]
    public void AMalformedRewriteThatKeepsLengthAndTimeRefusesAfterASecond()
    {
        DateTime written = DateTime.UtcNow.AddHours(-1);
        string good = Line(_other) + "\n";
        string path = Write(good);
        File.SetLastWriteTimeUtc(path, written);
        var clock = new Clock();
        var file = new RevocationFile(path, clock);
        file.Load();

        File.WriteAllText(path, new string('x', good.Length));
        File.SetLastWriteTimeUtc(path, written);
        clock.Advance(RevocationFile.Reuse);

        Assert.Throws<RevocationFileException>(file.Load);
        Assert.Throws<RevocationFileException>(file.Load);
    }

    // The first look is held inside the parser while the others arrive, and the read then takes far longer than the reuse time.
    [Fact]
    public void ManyLooksAtOnceReadTheFileOnce()
    {
        const int Others = 8;
        string path = Write("old");
        var clock = new Clock();
        using var parsing = new ManualResetEventSlim();
        using var finish = new ManualResetEventSlim(initialState: true);
        var file = new SharedFile<string>(path, 1024, content =>
        {
            parsing.Set();
            finish.Wait();
            return System.Text.Encoding.UTF8.GetString(content);
        }, RevocationFile.Reuse, clock);
        Assert.Equal("old", file.Load());

        Write("changed");
        parsing.Reset();
        finish.Reset();
        int asked = clock.Asked;
        var seen = new string[Others + 1];
        Thread[] looks = [.. Enumerable.Range(0, seen.Length).Select(i => new Thread(() => seen[i] = file.Load()))];
        looks[0].Start();
        parsing.Wait(TestContext.Current.CancellationToken);
        foreach (Thread look in looks[1..])
        {
            look.Start();
        }

        // Each look asks the time as it arrives, and the first once more before it reads.
        Assert.True(SpinWait.SpinUntil(() => clock.Asked >= asked + Others + 2, TimeSpan.FromSeconds(30)));
        clock.Advance(TimeSpan.FromMinutes(1));
        finish.Set();
        foreach (Thread look in looks)
        {
            look.Join();
        }

        Assert.All(seen, content => Assert.Equal("changed", content));
        Assert.Equal(2, file.Comparisons);
        Assert.Equal(2, file.Parses);
    }

    private sealed class Clock : TimeProvider
    {
        private long _now = 1;
        private int _asked;

        public int Asked => Volatile.Read(ref _asked);

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp()
        {
            Interlocked.Increment(ref _asked);
            return Interlocked.Read(ref _now);
        }

        public void Advance(TimeSpan by) => Interlocked.Add(ref _now, by.Ticks);
    }

    [Fact]
    public void AListIsParsedOnceHoweverOftenItIsAsked()
    {
        string path = Write(Krl(krl => krl.RevokeKey(Public(_user))));
        var file = new RevocationFile(path);
        foreach (DateTime written in new[] { DateTime.UtcNow, DateTime.UtcNow.AddHours(1), DateTime.UtcNow.AddHours(-1) })
        {
            // Just written, or dated ahead: neither is a reason to parse the same bytes again.
            File.SetLastWriteTimeUtc(path, written);
            for (int i = 0; i < 3; i++)
            {
                Assert.NotNull(file.Load().Find(Public(_user), null));
            }
        }

        Assert.Equal(1, file.Parses);

        Write("not a key\n");
        Assert.Throws<RevocationFileException>(file.Load);
        Assert.Throws<RevocationFileException>(file.Load);
        Assert.Equal(2, file.Parses);
    }

    [Fact]
    public void ALinkIsFollowedToTheListItNamesNow()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Making a link needs a privilege there.");
        string old = Write(System.Text.Encoding.UTF8.GetBytes("# none\n"), "old");
        string link = Path.Combine(_directory, "link");
        File.CreateSymbolicLink(link, old);
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-1));
        var file = new RevocationFile(link);
        Assert.Null(file.Load().Find(Public(_user), null));

        File.WriteAllText(old, Line(_user) + "\n");

        Assert.NotNull(file.Load().Find(Public(_user), null));
    }

    private sealed class Listed : ISshAuthenticator
    {
        public int Asked { get; private set; }

        public ImmutableArray<string> Methods => ["publickey", "password"];

        public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            Asked++;
            return ValueTask.FromResult(SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName)));
        }
    }

    private static SshPublicKeyAttempt Offer(ISigningKey key, SshCertificate? certificate = null) =>
        new("alice", new byte[32], Public(key), certificate, "ssh-ed25519", isSignatureVerified: false);

    [Fact]
    public async Task TheServerAsksNothingAboutARevokedKeyAndNothingAboutAnyWhileTheListCannotBeUsed()
    {
        string path = Path.Combine(_directory, "revoked");
        var inner = new Listed();
        var said = new List<string>();
        ISshAuthenticator authenticator = SshAuthenticators.RevokedKeys(path, inner, said.Add);
        async Task<bool> Accepts(SshAuthenticationAttempt attempt) =>
            await authenticator.AuthenticateAsync(attempt, default) is SshAuthenticationAccepted;

        // Missing: no key logs in, and other methods are as they were.
        Assert.False(await Accepts(Offer(_user)));
        Assert.False(await Accepts(Offer(_user)));
        Assert.Equal(0, inner.Asked);
        Assert.True(await Accepts(new SshPasswordAttempt("alice", new byte[32], "secret"u8.ToArray(), null)));
        Assert.Equal(inner.Methods, authenticator.Methods);

        Write(Krl(krl => krl.RevokeSerial(Public(_ca), 7)));
        Assert.True(await Accepts(Offer(_user)));
        Assert.False(await Accepts(Offer(_user, Certificate(serial: 7))));
        Assert.True(await Accepts(Offer(_user, Certificate(serial: 8))));

        Write("not a key\n");
        Assert.False(await Accepts(Offer(_other)));
        Write("SSHKRL\n\0 cut short");
        Assert.False(await Accepts(Offer(_other)));
        Write("");
        Assert.True(await Accepts(Offer(_other)));

        Assert.Equal(3, said.Count);
        Assert.Contains("cannot be read", said[0], StringComparison.Ordinal);
        Assert.StartsWith(path + ":1: ", said[1], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("key")]
    [InlineData("authority")]
    [InlineData("serial")]
    [InlineData("key id")]
    public async Task TheClientRefusesAHostCertificateThatIsRevoked(string way)
    {
        var builder = new SshCertificateBuilder(Public(_user), SshCertificateType.Host) { Serial = 3, KeyId = "web", NeverExpires = true };
        builder.Principals.Add("host");
        SshCertificate certificate = builder.Sign(_ca);
        string path = Write(Krl(krl => _ = way switch
        {
            "key" => krl.RevokeKey(Public(_user)),
            "authority" => krl.RevokeKey(Public(_ca)),
            "serial" => krl.RevokeSerial(Public(_ca), 3),
            _ => krl.RevokeKeyId(Public(_ca), "web"),
        }));
        var verifier = new RevokedHostKeyVerifier(SshHostKeyVerifiers.AcceptAnyInsecure(), [path]);

        SshHostKeyDecision refused = await verifier.VerifyAsync(new("host", 22, Public(_user), certificate), default);
        SshHostKeyDecision other = await verifier.VerifyAsync(new("host", 22, Public(_other), null), default);

        Assert.Equal((SshHostKeyStatus.Revoked, path), (refused.Status, refused.TrustedEntry));
        Assert.Equal(SshHostKeyStatus.Trusted, other.Status);
    }
}
