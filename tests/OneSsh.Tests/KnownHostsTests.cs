using System.Threading;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using static OneSsh.Tests.KnownHostsFixtures;

namespace OneSsh.Tests;

public sealed class KnownHostsTests
{
    private static readonly SshPublicKey Key = TestSigner.NewKey();
    private static readonly SshPublicKey Other = TestSigner.NewKey();

    private static SshHostKeyStatus Judge(string file, string host = "host.example", int port = 22, SshPublicKey? presented = null)
    {
        using var directory = new TempDirectory();
        ISshHostKeyVerifier verifier = SshHostKeyVerifiers.KnownHosts(directory.Write("known_hosts", file));
        return verifier.Verify(Context(presented ?? Key, host, port)).Status;
    }

    [Theory]
    [InlineData("host.example", "host.example", 22, true)]
    [InlineData("HOST.Example", "host.EXAMPLE", 22, true)]
    [InlineData("a,host.example,b", "host.example", 22, true)]
    [InlineData(",host.example,,", "host.example", 22, true)]
    [InlineData("h?st.*", "host.example", 22, true)]
    [InlineData("q?.example", "q.example", 22, false)]
    [InlineData("*.example,!host.example", "host.example", 22, false)]
    [InlineData("!host.example,*.example", "host.example", 22, false)]
    [InlineData("!nobody", "host.example", 22, false)]
    [InlineData("[host.example]:22", "host.example", 22, false)]
    [InlineData("[host.example]:2222", "host.example", 2222, true)]
    [InlineData("[host.example]:2222", "host.example", 22, false)]
    [InlineData("[*.example]:2*", "host.example", 2222, true)]
    [InlineData("host.example", "host.example", 2222, false)]
    [InlineData("2001:db8::1", "2001:DB8::1", 22, true)]
    [InlineData("[2001:db8::1]:2222", "2001:db8::1", 2222, true)]
    [InlineData("host.example.", "host.example", 22, false)]
    public void MatchesHostPatterns(string hosts, string host, int port, bool matches)
    {
        using var directory = new TempDirectory();
        SshKnownHostEntry entry = Assert.Single(SshKnownHosts.Read(directory.Write("kh", $"{hosts} {Line(Key)}\n")));
        Assert.Equal(matches, entry.Matches(host, port));
    }

    [Fact]
    public void ReadsCommentsMarkersAndSkipsWhatSshSkips()
    {
        using var directory = new TempDirectory();
        string blob = Convert.ToBase64String(Key.Blob.Span);
        string path = directory.Write("kh", string.Join('\n',
            "# comment",
            "",
            $"  lead.example {Line(Key)} a comment # more",
            $"tab.example\t{Key.TypeName}\t{blob}\r",
            $"@cert-authority  ca.example {Line(Key)}",
            $"@revoked rv.example {Line(Key)}",
            "future.example ssh-future AAAACnNzaC1mdXR1cmUAAAAA",
            $"@Revoked case.example {Line(Key)}",
            $"@unknown um.example {Line(Key)}",
            "bad.example ssh-ed25519 !!!",
            "short.example ssh-ed25519 AAAA",
            $"wrongtype.example ssh-rsa {blob}",
            "cut.example " + Line(Key)[..60],
            "nokey.example ssh-ed25519",
            "alone.example",
            new string('a', 70_000) + " " + Line(Key)));
        IReadOnlyList<SshKnownHostEntry> entries = SshKnownHosts.Read(path);
        Assert.Equal([3, 4, 5, 6, 7], entries.Select(e => e.LineNumber));
        Assert.Equal(SshKnownHostMarker.CertificateAuthority, entries[2].Marker);
        Assert.Equal(SshKnownHostMarker.Revoked, entries[3].Marker);
        Assert.Equal("ssh-future", entries[4].KeyType);
        Assert.Empty(SshKnownHosts.Read(directory.File("absent")));
    }

    [Fact]
    public void RandomInputNeverThrows()
    {
        var random = new Random(1);
        const string alphabet = "@|!*?,[]: \t\r\n#=abcAAAA1";
        for (int i = 0; i < 3000; i++)
        {
            var text = new StringBuilder(i % 2 == 0 ? "|1|" : "@revoked ");
            for (int n = random.Next(120); n > 0; n--)
            {
                text.Append(alphabet[random.Next(alphabet.Length)]);
            }

            text.Append(' ').Append(Line(Key).AsSpan(0, random.Next(Line(Key).Length)));
            foreach (SshKnownHostEntry entry in SshKnownHosts.Parse("x", Encoding.UTF8.GetBytes(text.ToString())))
            {
                entry.Matches("abc", 22);
            }
        }
    }

    [Fact]
    public void UnknownChangedAndRevokedKeys()
    {
        Assert.Equal(SshHostKeyStatus.Unknown, Judge(""));
        Assert.Equal(SshHostKeyStatus.Unknown, Judge($"elsewhere {Line(Key)}\n"));
        Assert.Equal(SshHostKeyStatus.Trusted, Judge($"host.example {Line(Other)}\nhost.example {Line(Key)}\n"));
        Assert.Equal(SshHostKeyStatus.Mismatch, Judge($"host.example {Line(Other)}\n"));
        Assert.Equal(SshHostKeyStatus.Mismatch, Judge("host.example ssh-future AAAACnNzaC1mdXR1cmUAAAAA\n"));
        Assert.Equal(SshHostKeyStatus.Revoked, Judge($"host.example {Line(Key)}\n@revoked * {Line(Key)}\n"));
        Assert.Equal(SshHostKeyStatus.Unknown, Judge($"@revoked * {Line(Other)}\n"));
    }

    [Fact]
    public void AnotherPortFallsBackToTheBareNameOnlyToTrustOrRevoke()
    {
        Assert.Equal(SshHostKeyStatus.Trusted, Judge($"host.example {Line(Key)}\n", port: 2222));
        Assert.Equal(SshHostKeyStatus.Unknown, Judge($"host.example {Line(Other)}\n", port: 2222));
        Assert.Equal(SshHostKeyStatus.Mismatch, Judge($"host.example {Line(Key)}\n[host.example]:2222 {Line(Other)}\n", port: 2222));
        Assert.Equal(SshHostKeyStatus.Revoked, Judge($"[host.example]:2222 {Line(Key)}\n@revoked host.example {Line(Key)}\n", port: 2222));
    }

    [Fact]
    public void RevokedWinsAcrossFilesAndErrorsNameFileAndLine()
    {
        using var directory = new TempDirectory();
        string user = directory.Write("user", $"host.example {Line(Key)}\n");
        string global = directory.Write("global", $"# x\n@revoked host.example {Line(Key)}\n");
        SshHostKeyContext context = Context(Key);
        var error = Assert.IsType<SshHostKeyMismatchException>(
            SshHostKeyVerifiers.KnownHosts(user, global).Verify(context).ToException(context));
        Assert.True(error.Revoked);
        Assert.Equal(global + ":2", error.TrustedEntry);

        SshHostKeyContext changed = Context(Other);
        var mismatch = Assert.IsType<SshHostKeyMismatchException>(
            SshHostKeyVerifiers.KnownHosts(user).Verify(changed).ToException(changed));
        Assert.False(mismatch.Revoked);
        Assert.Contains(user + ":1", mismatch.Message);

        SshHostKeyContext unknown = Context(Other, "new.example");
        var first = Assert.IsType<SshHostKeyUnknownException>(
            SshHostKeyVerifiers.KnownHosts(user).Verify(unknown).ToException(unknown));
        Assert.Contains($"Fingerprint(\"{Other.Fingerprint}\")", first.Message);
        Assert.Contains("AcceptNew()", first.Message);
    }

    [Fact]
    public void HashedNamesWrittenHereAreFound()
    {
        byte[] written = SshKnownHosts.Append([], "Host.Example", 2222, Key, hash: true);
        SshKnownHostEntry entry = Assert.Single(SshKnownHosts.Parse("x", written));
        Assert.True(entry.IsHashed);
        Assert.DoesNotContain("host", entry.Hosts, StringComparison.OrdinalIgnoreCase);
        Assert.True(entry.Matches("host.example", 2222));
        Assert.False(entry.Matches("host.example", 22));
    }

    [Fact]
    public void MatchingAgreesWithSshKeygen()
    {
        using var directory = new TempDirectory();
        var random = new Random(7);
        string[] names = ["host.example", "Host.Example", "a.b", "2001:db8::1", "::1", "FE80::2%eth0", "10.0.0.1", "srv"];
        int[] ports = [22, 2222, 22022];
        string Pattern()
        {
            string name = names[random.Next(names.Length)];
            if (random.Next(4) == 0)
            {
                int at = random.Next(name.Length);
                name = random.Next(2) == 0 ? name[..at] + "*" : name[..at] + "?" + name[(at + 1)..];
            }

            int port = ports[random.Next(ports.Length)];
            name = port == 22 && random.Next(5) != 0 ? name : $"[{name}]:{port}";
            return random.Next(6) == 0 ? "!" + name : name;
        }

        var lines = new StringBuilder();
        for (int i = 0; i < 150; i++)
        {
            string marker = random.Next(8) switch { 0 => "@revoked ", 1 => "@cert-authority ", _ => string.Empty };
            string hosts = string.Join(',', Enumerable.Range(0, 1 + random.Next(3)).Select(_ => Pattern()));
            lines.Append(marker).Append(hosts).Append(' ').Append(Line(Key)).Append('\n');
        }

        string plain = directory.Write("plain", lines.ToString());

        // The same names hashed by ssh-keygen: one line per name, no patterns.
        var literal = new StringBuilder();
        foreach (string name in names)
        {
            literal.Append(name).Append(' ').Append(Line(Key)).Append('\n');
            literal.Append('[').Append(name).Append("]:2222 ").Append(Line(Key)).Append('\n');
        }

        string hashed = directory.Write("hashed", literal.ToString());
        SshKeygen("-H", "-f", hashed);
        Assert.StartsWith("|1|", File.ReadAllText(hashed));

        foreach (string path in new[] { plain, hashed })
        {
            IReadOnlyList<SshKnownHostEntry> entries = SshKnownHosts.Read(path);
            foreach (string host in names)
            {
                foreach (int port in ports)
                {
                    // ssh lower-cases the name before asking; ssh-keygen -F takes it as given.
                    string query = port == 22 ? host.ToLowerInvariant() : $"[{host.ToLowerInvariant()}]:{port}";
                    int[] theirs = [.. SshKeygen("-F", query, "-f", path).Split('\n')
                        .Where(l => l.StartsWith("# Host ", StringComparison.Ordinal))
                        .Select(l => int.Parse(l[(l.IndexOf("line ", StringComparison.Ordinal) + 5)..].Split(' ')[0], System.Globalization.CultureInfo.InvariantCulture))];
                    int[] ours = [.. entries.Where(e => e.Matches(host, port)).Select(e => e.LineNumber)];
                    Assert.True(theirs.SequenceEqual(ours), $"{query}: ssh-keygen {string.Join(' ', theirs)}; ours {string.Join(' ', ours)}");
                }
            }
        }

        // And ssh-keygen finds what this library writes, hashed or not.
        string written = directory.File("written");
        File.WriteAllBytes(written, SshKnownHosts.Append(SshKnownHosts.Append([], "Plain.Example", 22, Key, false), "2001:db8::9", 2222, Key, true));
        Assert.Contains("line 1", SshKeygen("-F", "plain.example", "-f", written));
        Assert.Contains("line 2", SshKeygen("-F", "[2001:db8::9]:2222", "-f", written));
    }
}
