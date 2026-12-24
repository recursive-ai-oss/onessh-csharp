using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A key file says how much work opening it takes. All keys here are test keys; the passphrase of each is
/// "test-passphrase".</summary>
public class KeyFileCostTests
{
    private const string Passphrase = "test-passphrase";

    // "openssl pkcs8 -topk8 -scrypt" (OpenSSL 3.5.5): N = 2^14, r = 8, p = 1.
    private const string ScryptDefault = """
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBDmrTiF1H/h9IdiQEFg
        TdO6AgJAAAIBCAIBATAdBglghkgBZQMEASoEECf38uAIPMl/7PECsSJuV5cEQJfM
        M3UO3JoE0emjy0RkUXlt9Sy3ZCCLo24m4h22tiMW/Yhvx3XLPnfPcQXGVzuLau/Z
        gSHzSAe40qFkXBh6IYo=
        -----END ENCRYPTED PRIVATE KEY-----
        """;

    // Written by hand: N = 2^20, r = 8, p = 8, over random ciphertext.
    private const string ScryptTooDear = """
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        MIGcMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBBAp0XsvS8xvK3/FesbriTlAg
        MQAAACAQgCAQgwHQYJYIZIAWUDBAEqBBBFGGXZw12WK69Fn7BC+xXNBEBoyvRTLb/X7phQ
        8YiYFl6ajvBCHn+r6ZlDvS2XEoxvGHVv4Pat7s65p0f1z2utlARFLja1MqoVcS3sTus7y2
        YV
        -----END ENCRYPTED PRIVATE KEY-----
        """;

    // An OpenSSH key whose round count was changed to 4097 afterwards.
    private const string BcryptTooDear = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBKbbTq/w
        uJ+8JU2faqXymKAAAQAQAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIIcY1foHc4FQ7Qp2
        YUocOrqSlz6461Fr2WCvx6t5UIJ4AAAAkBsqPAj95Ug9J6/gcw49NIfCMncQSzzrVoNiqp
        n/81LXb2NNIV0N6MOQgXOVFKYhOgQJWnrHFuo/wqrfKouCBR+MU7IezC924lpxsE9H+v1z
        m46p8XE4VqQw/wnkcBOixAiJJA+Lo4yAIh6AluXLknedRNGdlf13+eT9wi8uqqO8YdhCRI
        0Hotj0645zaYQfEQ==
        -----END OPENSSH PRIVATE KEY-----
        """;

    [Theory]
    [InlineData(ScryptTooDear, "the program that wrote it")]
    [InlineData(BcryptTooDear, "ssh-keygen -p -a 100")]
    public void AFileAskingForTooMuchWorkIsRefusedWithTheReason(string file, string remedy)
    {
        // Had the work been done, the answer would have been a wrong passphrase.
        var error = Assert.Throws<NotSupportedException>(() => Open(file));
        Assert.Contains("more work than is allowed", error.Message, StringComparison.Ordinal);
        Assert.Contains(remedy, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TheScryptKeyOpenSslWritesByDefaultOpens()
    {
        using var key = (IDisposable)Open(ScryptDefault);
    }

    [Fact]
    public void AnOpenSshKeyOfAHundredRoundsOpens()
    {
        using Ed25519PrivateKey generated = Ed25519PrivateKey.Generate();
        using PrivateKeyInfo info = PrivateKeyInfo.FromEd25519(generated);
        string file = SshPrivateKey.Create(info, "test key", Passphrase, new SshKeyWriteOptions { Rounds = 100 }).ToPem();

        using var key = (IDisposable)Open(file);
    }

    // N = 2^20, r = 8, p = 1 takes seconds to open, so only the bound is compared with it.
    [Fact]
    public void TheScryptBoundAdmitsTheSettingAdvisedForFiles() =>
        Assert.True(KeyFile.Limits.Kdf.MaxScryptWork >= (1L << 20) * 8 * 1);

    private static ISigningKey Open(string file) => SshKeyFile.Read(System.Text.Encoding.ASCII.GetBytes(file), Passphrase);
}
