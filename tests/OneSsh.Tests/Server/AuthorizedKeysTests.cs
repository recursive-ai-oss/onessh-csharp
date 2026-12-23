using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Server;
using Xunit;

namespace OneSsh.Tests.Server;

internal static class Fixtures
{
    public static string Line(string name) => File.ReadAllText(Path.Combine(Folder(), name + ".pub")).Trim();

    public static SshPublicKey Key(string name) => SshPublicKey.ParseAuthorizedKey(Line(name));

    public static SshCertificate Certificate(string name) => SshCertificate.ParseLine(Line(name + "-cert"));

    private static string Folder([CallerFilePath] string file = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(file)!, "../../../testdata/server"));
}

internal sealed class FixedTime(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;

    public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.CreateCustomTimeZone("test", TimeSpan.FromHours(2), "test", "test");
}

public class AuthorizedKeysTests
{
    private static readonly DateTimeOffset Now = new(2030, 6, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly SshSessionPolicy Everything = new()
    {
        AllowShell = true,
        AllowExec = true,
        AllowPty = true,
        Subsystems = ["sftp"],
        AcceptEnvironment = ["LANG", "APP_*"],
        LocalForwarding = [new("*", null)],
        RemoteForwarding = [new("*", null)],
        LocalStreamForwarding = ["*"],
        RemoteStreamForwarding = ["*"],
        AllowAgentForwarding = true,
        AllowX11Forwarding = true,
    };

    private static SshPublicKeyAttempt Attempt(string? certificate = null, string address = "127.0.0.1", bool signed = true, string key = "user", string user = "alice")
    {
        SshCertificate? cert = certificate is null ? null : Fixtures.Certificate(certificate);
        return new SshPublicKeyAttempt(user, new byte[32], cert?.PublicKey ?? Fixtures.Key(key), cert, "ssh-ed25519", signed)
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Parse(address), 50000),
        };
    }

    // The policy a key with this line gets from a principal allowed everything, or null when it is refused.
    private static async Task<SshSessionPolicy?> Grant(string text, SshPublicKeyAttempt? attempt = null, SshSessionPolicy? principal = null)
    {
        var authenticator = new AuthorizedKeysAuthenticator((_, _) => ValueTask.FromResult<string?>(text), new FixedTime(Now));
        SshAuthenticationResult result = await authenticator.AuthenticateAsync(attempt ?? Attempt(), CancellationToken.None);
        return result is SshAuthenticationAccepted accepted ? (principal ?? Everything).Restrict(accepted.Restriction!) : null;
    }

    private static string Keyed(string options) => options + " " + Fixtures.Line("user");

    private static string Authority(string options = "") => "cert-authority" + (options.Length > 0 ? "," + options : "") + " " + Fixtures.Line("ca");

    // Each of these looks like a line break to something. Only LF is one here, as in sshd.
    [Theory]
    [InlineData('\r')]
    [InlineData('\f')]
    [InlineData('\v')]
    [InlineData('\u0085')]
    [InlineData('\u2028')]
    [InlineData('\u2029')]
    public async Task OnlyALineFeedStartsAnotherKey(char c)
    {
        string other = Fixtures.Line("ca");
        string hidden = Fixtures.Line("user");
        Assert.Null(await Grant($"restrict {other} laptop{c}{hidden}"));
        Assert.Null(await Grant($"# old key{c}{hidden}\n{other}"));
        Assert.Null(await Grant($"command=\"a{c}{hidden}\" {other}"));
        Assert.NotNull(await Grant($"# comment\r\n{hidden}\r\n"));
        Assert.NotNull(await Grant($"{hidden} a{c}comment"));
    }

    [Theory]
    [InlineData("\u00a0")]
    [InlineData("\f")]
    [InlineData("\v")]
    [InlineData("\u2003")]
    [InlineData("\r")]
    public async Task OnlySpaceAndTabSeparateFields(string c)
    {
        string[] fields = Fixtures.Line("user").Split(' ');
        Assert.Null(await Grant(c + Fixtures.Line("user")));
        Assert.Null(await Grant(fields[0] + c + fields[1]));
        Assert.Null(await Grant($"{fields[0]} {fields[1]}{c}comment"));
        Assert.Null(await Grant("restrict" + c + Fixtures.Line("user")));
        Assert.NotNull(await Grant($" \t{fields[0]} \t {fields[1]}\tcomment"));
    }

    [Fact]
    public async Task APlainKeyGetsThePrincipalsPolicyAndNoMore()
    {
        SshSessionPolicy policy = (await Grant(Fixtures.Line("user")))!;
        Assert.True(policy is { AllowShell: true, AllowExec: true, AllowPty: true, AllowAgentForwarding: true, AllowX11Forwarding: true });
        Assert.Equal(["sftp"], policy.Subsystems);
        Assert.Equal(["LANG", "APP_*"], policy.AcceptEnvironment);

        SshSessionPolicy none = (await Grant(Fixtures.Line("user"), principal: SshSessionPolicy.None))!;
        Assert.False(none.AllowShell || none.AllowExec || none.AllowPty || none.AllowAgentForwarding || none.AllowX11Forwarding);
        Assert.Empty(none.LocalForwarding);
        Assert.Empty(none.RemoteForwarding);
        Assert.Empty(none.Subsystems);
    }

    [Fact]
    public async Task AnUnlistedKeyIsRefused()
    {
        Assert.Null(await Grant(Fixtures.Line("other")));
        Assert.Null(await Grant(""));
        Assert.Null(await Grant("# " + Fixtures.Line("user")));
    }

    [Theory]
    [InlineData("frobnicate")]
    [InlineData("no-pty,frobnicate=\"x\"")]
    [InlineData("command=true")]
    [InlineData("command=\"unterminated")]
    [InlineData("command=\"a\",command=\"b\"")]
    [InlineData("from=\"127.0.0.1\",from=\"127.0.0.1\"")]
    [InlineData("from=\"127.0.0.0/33,*\"")]
    [InlineData("from=\"127.0.0.1/8\"")]
    [InlineData("principals=\"alice\"")]
    [InlineData("expiry-time=\"2099\"")]
    [InlineData("environment=\"NOVALUE\"")]
    [InlineData("permitopen=\"8080\"")]
    [InlineData("permitopen=\"host:0\"")]
    [InlineData("permitopen=\"host:65536\"")]
    [InlineData("permitlisten=\"::1:22\"")]
    [InlineData("no-pty=\"x\"")]
    public async Task ALineNotFullyUnderstoodGrantsNothing(string options) => Assert.Null(await Grant(Keyed(options)));

    [Fact]
    public async Task AGoodLineAfterABadOneStillCounts()
    {
        string text = Keyed("frobnicate") + "\ngarbage\n" + Keyed("no-pty") + "\n";
        Assert.False((await Grant(text))!.AllowPty);
    }

    [Fact]
    public async Task RestrictTurnsEverythingOffAndLaterOptionsTurnItOnInOrder()
    {
        SshSessionPolicy policy = (await Grant(Keyed("restrict")))!;
        Assert.False(policy.AllowPty || policy.AllowAgentForwarding || policy.AllowX11Forwarding);
        Assert.Empty(policy.LocalForwarding);
        Assert.Empty(policy.RemoteForwarding);
        Assert.Empty(policy.LocalStreamForwarding);
        Assert.Empty(policy.RemoteStreamForwarding);
        Assert.True(policy is { AllowExec: true, AllowShell: true });

        SshSessionPolicy opened = (await Grant(Keyed("RESTRICT,pty,port-forwarding,agent-forwarding,X11-forwarding")))!;
        Assert.True(opened is { AllowPty: true, AllowAgentForwarding: true, AllowX11Forwarding: true });
        Assert.NotEmpty(opened.LocalForwarding);
        Assert.False((await Grant(Keyed("pty,restrict")))!.AllowPty);

        // An option never grants what the principal lacks.
        Assert.False((await Grant(Keyed("restrict,pty,port-forwarding"), principal: SshSessionPolicy.None))!.AllowPty);
    }

    [Fact]
    public async Task TheNoOptionsEachRemoveOneThing()
    {
        Assert.False((await Grant(Keyed("no-pty")))!.AllowPty);
        Assert.False((await Grant(Keyed("no-agent-forwarding")))!.AllowAgentForwarding);
        Assert.False((await Grant(Keyed("no-X11-forwarding")))!.AllowX11Forwarding);
        SshSessionPolicy noPorts = (await Grant(Keyed("no-port-forwarding,no-user-rc")))!;
        Assert.Empty(noPorts.LocalForwarding);
        Assert.Empty(noPorts.RemoteForwarding);
        Assert.Empty(noPorts.LocalStreamForwarding);
        Assert.True(noPorts.AllowPty);
    }

    [Fact]
    public async Task ACommandIsForcedWithItsQuoting()
    {
        Assert.Equal("echo \"a  b\" c:\\\\d", (await Grant(Keyed("command=\"echo \\\"a  b\\\" c:\\\\d\"")))!.ForcedCommand);
        Assert.Equal("", (await Grant(Keyed("command=\"\"")))!.ForcedCommand);
        Assert.Null((await Grant(Fixtures.Line("user")))!.ForcedCommand);
    }

    [Theory]
    [InlineData("127.0.0.1", "127.0.0.1", true)]
    [InlineData("127.0.0.1", "127.0.0.2", false)]
    [InlineData("10.0.0.0/8,192.168.?.*", "192.168.1.7", true)]
    [InlineData("10.0.0.0/8", "::ffff:10.1.2.3", true)]
    [InlineData("10.0.0.0/8", "11.1.2.3", false)]
    [InlineData("!10.0.0.1,10.0.0.*", "10.0.0.1", false)]
    [InlineData("!10.0.0.1,10.0.0.*", "10.0.0.2", true)]
    [InlineData("!10.0.0.1", "10.0.0.2", false)]
    [InlineData("2001:db8::/32", "2001:db8::1", true)]
    [InlineData("localhost", "127.0.0.1", false)]
    [InlineData("10.0.0.*, !10.0.0.5", "10.0.0.5", false)]
    [InlineData("10.0.0.*,! 10.0.0.5", "10.0.0.5", false)]
    [InlineData("10.0.0.*,!10.0.0.5 ", "10.0.0.5", false)]
    [InlineData("10.0.0.*,	!10.0.0.5", "10.0.0.5", false)]
    [InlineData("10.0.0.0/8, !10.0.0.5", "10.0.0.5", false)]
    [InlineData("10.0.0.*, !10.0.0.5", "10.0.0.6", false)]
    public async Task FromLimitsTheClientsAddress(string list, string address, bool granted) =>
        Assert.Equal(granted, await Grant(Keyed($"from=\"{list}\""), Attempt(address: address)) is not null);

    [Fact]
    public async Task FromRefusesAClientWithoutAnAddress()
    {
        var attempt = new SshPublicKeyAttempt("alice", new byte[32], Fixtures.Key("user"), null, "ssh-ed25519", true);
        Assert.Null(await Grant(Keyed("from=\"*\""), attempt));
        Assert.NotNull(await Grant(Fixtures.Line("user"), attempt));
    }

    [Theory]
    [InlineData("expiry-time=\"20300602\"", true)]
    [InlineData("expiry-time=\"20300531\"", false)]
    [InlineData("expiry-time=\"203006011201Z\"", true)]
    [InlineData("expiry-time=\"20300601120000Z\"", false)]
    [InlineData("expiry-time=\"203006011401\"", true)]
    [InlineData("expiry-time=\"203006011359\"", false)]
    [InlineData("expiry-time=\"20990101\",expiry-time=\"20000101\"", false)]
    public async Task ExpiryTimeIsLocalUnlessMarkedUtc(string options, bool granted) =>
        Assert.Equal(granted, await Grant(Keyed(options)) is not null);

    [Fact]
    public async Task PermitOpenAndPermitListenNarrowForwarding()
    {
        SshSessionPolicy open = (await Grant(Keyed("permitopen=\"db:5432\",permitopen=\"[::1]:*\"")))!;
        // The principal grants every address, so a name the key narrows it to may resolve to any.
        Assert.Equal(
            [new SshForwardRule("db", 5432) { AllowNonPublicAddresses = true }, new SshForwardRule("::1", null) { AllowNonPublicAddresses = true }],
            open.LocalForwarding);
        Assert.Empty(open.LocalStreamForwarding);
        Assert.Equal([new SshForwardRule("*", null)], open.RemoteForwarding);

        // permitopen takes literal hosts: a partial wildcard grants nothing but still restricts.
        Assert.Empty((await Grant(Keyed("permitopen=\"10.0.0.*:22\"")))!.LocalForwarding);
        Assert.Empty((await Grant(Keyed("restrict,permitopen=\"db:5432\"")))!.LocalForwarding);

        SshSessionPolicy listen = (await Grant(Keyed("permitlisten=\"8080\",permitlisten=\"127.*:*\"")))!;
        Assert.Equal([new SshForwardRule("*", 8080), new SshForwardRule("127.*", null)], listen.RemoteForwarding);
        Assert.Empty(listen.RemoteStreamForwarding);

        var narrow = Everything with { LocalForwarding = [new("db", null)] };
        Assert.Equal([new SshForwardRule("db", 5432)], (await Grant(Keyed("permitopen=\"db:5432\",permitopen=\"web:80\""), principal: narrow))!.LocalForwarding);
    }

    [Fact]
    public async Task EnvironmentSetsOnlyWhatTheClientCouldHaveSet()
    {
        SshSessionPolicy policy = (await Grant(
            Keyed("environment=\"APP_MODE=a\",environment=\"APP_MODE=b\",environment=\"LD_PRELOAD=/x.so\",environment=\"LANG=C\""),
            principal: Everything with { Environment = Everything.Environment.Add("LANG", "set-by-server") }))!;
        Assert.Equal("a", policy.Environment["APP_MODE"]);
        Assert.Equal("set-by-server", policy.Environment["LANG"]);
        Assert.False(policy.Environment.ContainsKey("LD_PRELOAD"));
    }

    [Fact]
    public async Task AnAuthorityLineAcceptsItsCertificates()
    {
        Assert.NotNull(await Grant(Authority(), Attempt("alice")));
        Assert.Null(await Grant(Authority(), Attempt("alice", user: "bob")));
        Assert.Null(await Grant(Authority(), Attempt("nobody")));
        Assert.Null(await Grant(Authority(), Attempt("expired")));
        Assert.Null(await Grant(Authority(), Attempt("host")));
        Assert.Null(await Grant(Authority(), Attempt("critical")));

        // Not an authority: the CA's own key does not sign in through that line, nor do certificates through an ordinary line.
        Assert.Null(await Grant(Authority(), Attempt(key: "ca")));
        Assert.Null(await Grant(Fixtures.Line("ca"), Attempt("alice")));
        Assert.Null(await Grant(Fixtures.Line("user"), Attempt("alice")));
        Assert.Null(await Grant("cert-authority " + Fixtures.Line("other"), Attempt("alice")));
    }

    [Fact]
    public async Task ACertificateThatDoesNotCheckOutIsRefused()
    {
        // Not yet valid, expired, a host certificate, no principals, an unknown critical option.
        foreach (string name in (string[])["future", "expired", "host", "nobody", "critical"])
        {
            Assert.Null(await Grant(Authority(), Attempt(name)));
            Assert.Same(SshAuthenticationResult.Reject, await SshAuthenticators.CertificateAuthorities(Fixtures.Key("ca"))
                .AuthenticateAsync(Attempt(name), CancellationToken.None));
        }

        // An authority signature that does not verify.
        byte[] blob = Fixtures.Certificate("alice").Blob.ToArray();
        blob[^1] ^= 1;
        SshCertificate tampered = SshCertificate.Parse(blob);
        var attempt = new SshPublicKeyAttempt("alice", new byte[32], tampered.PublicKey, tampered, "ssh-ed25519", true);
        Assert.Null(await Grant(Authority(), attempt));

        // A certificate offered with a key it does not certify.
        var other = new SshPublicKeyAttempt("alice", new byte[32], Fixtures.Key("other"), Fixtures.Certificate("alice"), "ssh-ed25519", true);
        Assert.Null(await Grant(Authority(), other));
    }

    // A public key only: no authenticator is needed to check what a line asks of the signature's flags.
    private static SshPublicKey SecurityKey()
    {
        using var writer = new SshWriter();
        writer.WriteString("sk-ssh-ed25519@openssh.com");
        writer.WriteString(Fixtures.Key("user").Ed25519Key.Span);
        writer.WriteString("ssh:");
        return SshPublicKey.Parse(writer.Written);
    }

    [Theory]
    [InlineData("", 0x01, true, false)]
    [InlineData("", 0x00, false, false)]
    [InlineData("", null, true, false)]
    [InlineData("no-touch-required", 0x00, true, true)]
    [InlineData("verify-required", 0x01, false, false)]
    [InlineData("verify-required", 0x05, true, false)]
    [InlineData("verify-required", 0x04, false, false)]
    [InlineData("verify-required", null, false, false)]
    [InlineData("no-touch-required,verify-required", 0x04, true, true)]
    public async Task SecurityKeysNeedATouchUnlessTheLineSaysOtherwise(string options, int? flags, bool granted, bool withoutTouch)
    {
        SshPublicKey key = SecurityKey();
        var authenticator = SshAuthenticators.AuthorizedKeys((_, _) => ValueTask.FromResult<string?>((options + " " + key.ToAuthorizedKey()).Trim()));
        var attempt = new SshPublicKeyAttempt("alice", new byte[32], key, null, key.TypeName, true) { SecurityKeyFlags = (byte?)flags };
        SshAuthenticationResult result = await authenticator.AuthenticateAsync(attempt, CancellationToken.None);
        Assert.Equal(granted, result is SshAuthenticationAccepted);
        Assert.Equal(withoutTouch, result is SshAuthenticationAccepted { AllowsAbsentUser: true });

        // A query has no signature yet, so it asks for none of this.
        var query = new SshPublicKeyAttempt("alice", new byte[32], key, null, key.TypeName, false);
        Assert.IsType<SshAuthenticationAccepted>(await authenticator.AuthenticateAsync(query, CancellationToken.None));
    }

    [Fact]
    public async Task PrincipalsNamesWhoTheCertificateMustBeFor()
    {
        Assert.NotNull(await Grant(Authority("principals=\"ops,alice\""), Attempt("alice", user: "bob")));
        Assert.Null(await Grant(Authority("principals=\"ops\""), Attempt("alice")));
        Assert.Null(await Grant(Authority("principals=\"ops\""), Attempt("nobody")));
    }

    [Fact]
    public async Task CertificateOptionsNarrow()
    {
        Assert.Equal("backup --now", (await Grant(Authority(), Attempt("forced")))!.ForcedCommand);
        Assert.Equal("backup --now", (await Grant(Authority("command=\"backup --now\""), Attempt("forced")))!.ForcedCommand);
        Assert.Null(await Grant(Authority("command=\"other\""), Attempt("forced")));

        SshSessionPolicy bare = (await Grant(Authority(), Attempt("nopty")))!;
        Assert.False(bare.AllowPty || bare.AllowAgentForwarding || bare.AllowX11Forwarding);
        Assert.Empty(bare.LocalForwarding);
        Assert.False((await Grant(Authority("no-pty"), Attempt("alice")))!.AllowPty);

        Assert.NotNull(await Grant(Authority(), Attempt("source", address: "10.2.3.4")));
        Assert.Null(await Grant(Authority(), Attempt("source", address: "127.0.0.1")));
    }

    [Fact]
    public async Task TheAuthorityAuthenticatorChecksTheSameAndAsksAboutRevocation()
    {
        ISshAuthenticator trusted = SshAuthenticators.CertificateAuthorities(Fixtures.Key("ca"));
        Assert.IsType<SshAuthenticationAccepted>(await trusted.AuthenticateAsync(Attempt("alice"), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await trusted.AuthenticateAsync(Attempt("nobody"), CancellationToken.None));
        Assert.Same(SshAuthenticationResult.Reject, await trusted.AuthenticateAsync(Attempt(), CancellationToken.None));
        ISshAuthenticator revoking = SshAuthenticators.CertificateAuthorities([Fixtures.Key("ca")], certificate => certificate.KeyId == "test-alice");
        Assert.Same(SshAuthenticationResult.Reject, await revoking.AuthenticateAsync(Attempt("alice"), CancellationToken.None));
    }

    [Fact]
    public async Task AFileIsReadAndAMissingOneGrantsNothing()
    {
        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        ISshAuthenticator authenticator = SshAuthenticators.AuthorizedKeys(path);
        Assert.Same(SshAuthenticationResult.Reject, await authenticator.AuthenticateAsync(Attempt(), CancellationToken.None));
        await File.WriteAllTextAsync(path, Fixtures.Line("user") + "\n", TestContext.Current.CancellationToken);
        try
        {
            var accepted = Assert.IsType<SshAuthenticationAccepted>(await authenticator.AuthenticateAsync(Attempt(), CancellationToken.None));
            Assert.Equal("alice", accepted.Principal.Name);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task RandomLinesNeverThrowAndNeverMatchAnotherKey()
    {
        var random = new Random(7);
        string alphabet = "abcdefgh-=,\"\\ \t#:*?![]/0123456789.";
        string good = Keyed("restrict,command=\"x\",from=\"127.0.0.0/8\",permitopen=\"[::1]:*\",expiry-time=\"20990101\"");
        for (int i = 0; i < 3000; i++)
        {
            var line = new StringBuilder(good);
            for (int j = random.Next(1, 4); j > 0; j--)
            {
                int at = random.Next(line.Length);
                line[at] = alphabet[random.Next(alphabet.Length)];
            }

            Assert.Null(await Grant(line.ToString(), Attempt(key: "other")));
        }
    }
}
