using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Cli;

namespace RecursiveAI.OneSsh.Tests;

// An error for a refused host key must not advise removing what refused it.
public sealed class HostKeyAdviceTests
{
    private static readonly SshPublicKey Key = SshPublicKey.Parse(Convert.FromBase64String("AAAAC3NzaC1lZDI1NTE5AAAAIMisrSxQz3BzTbyaEt7u6XBseF6TkaYFkRjv2NZXytxe"));

    [Fact]
    public void ARevokedKeyIsNotMetWithAdviceToRemoveTheEntry()
    {
        var error = new SshHostKeyMismatchException("h.test", 22, Key, revoked: true, "known_hosts:2");
        Assert.DoesNotContain("remove the old entry", Report.Describe(error));
    }

    [Fact]
    public void ARefusedCertificateIsNotMetWithAdviceToRemoveTheAuthority()
    {
        var error = new SshHostKeyMismatchException(
            "h.test", 22, Key, revoked: false, "known_hosts:1", certificateProblem: "it has expired");
        Assert.Contains("it has expired", error.Message);
        foreach (string text in new[] { error.Message, Report.Describe(error) })
        {
            Assert.DoesNotContain("remove", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ssh-keygen -R", text);
        }
    }

    [Fact]
    public void AChangedPlainKeyStillSaysHowToRecordTheNewOne() =>
        Assert.Contains("ssh-keygen -R", Report.Describe(new SshHostKeyMismatchException("h.test", 22, Key, revoked: false, "known_hosts:3")));
}
