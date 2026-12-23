using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Cryptography;

namespace OneSsh.Tests;

public class AlgorithmTests
{
    // What "ssh -G" and "sshd -T" of OpenSSH 10.6 report, minus hmac-sha1 (legacy here) and ssh-mldsa44-ed25519 (not supported).
    private const string ClientKex = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256";
    private const string Ciphers = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr";
    private const string Macs = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512";
    private const string Signatures = "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,webauthn-sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256";

    [Fact]
    public void DefaultsFollowOpenSsh()
    {
        SshAlgorithmPreferences client = SshAlgorithms.Default(SshRole.Client);
        SshAlgorithmPreferences server = SshAlgorithms.Default(SshRole.Server);
        Assert.Equal(ClientKex, string.Join(',', client.KeyExchange));
        Assert.Equal(ClientKex[..ClientKex.IndexOf(",diffie", StringComparison.Ordinal)], string.Join(',', server.KeyExchange));
        Assert.Equal(Ciphers, string.Join(',', client.Ciphers));
        Assert.Equal(Macs, string.Join(',', server.Macs));
        Assert.Equal(Signatures, string.Join(',', client.HostKey));
        Assert.Equal(Signatures, string.Join(',', server.PublicKey));
        Assert.Equal(["none"], client.Compression);
        Assert.Equal(["none", "zlib@openssh.com"], server.Compression);
    }

    [Theory]
    [InlineData(SshRole.Client)]
    [InlineData(SshRole.Server)]
    public void LegacyNamesAreOnlyInTheLegacySet(SshRole role)
    {
        string[] legacy = ["ssh-rsa", "ssh-dss", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "aes128-cbc", "3des-cbc", "hmac-sha1", "hmac-md5", "hmac-sha1-96"];
        foreach (string name in legacy)
        {
            Assert.DoesNotContain(name, Names(SshAlgorithms.Default(role)));
            Assert.DoesNotContain(name, Names(SshAlgorithms.Fips(role)));
            Assert.Contains(name, Names(SshAlgorithms.Legacy(role)));
        }
    }

    [Fact]
    public void EveryCipherAndMacNameHasItsSizes()
    {
        SshAlgorithmPreferences all = SshAlgorithms.Legacy(SshRole.Client);
        Assert.All(all.Ciphers, static name => Assert.NotNull(CipherSpec.Find(name)));
        Assert.All(all.Macs, static name => Assert.NotNull(MacSpec.Find(name)));
        Assert.Equal(new MacSpec("umac-128-etm@openssh.com", 16, 16, true), MacSpec.Find("umac-128-etm@openssh.com"));
    }

#if !ONECRYPTO_CHACHA20_POLY1305 && !ONECRYPTO_AES_CTR && !ONECRYPTO_UMAC && !ONECRYPTO_FFDH && !ONECRYPTO_SNTRUP761
    [Fact]
    public void AlgorithmsWithoutAPublishedPrimitiveAreNotOffered()
    {
        SshAlgorithmPreferences offered = SshAlgorithms.Available(SshAlgorithms.Legacy(SshRole.Client));
        foreach (string name in (string[])["chacha20-poly1305@openssh.com", "aes128-ctr", "umac-64@openssh.com", "sntrup761x25519-sha512", "diffie-hellman-group14-sha256", "ssh-dss", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"])
        {
            Assert.DoesNotContain(name, Names(offered));
        }

        Assert.Equal("mlkem768x25519-sha256", offered.KeyExchange[0]);
        Assert.NotEmpty(offered.Ciphers);
        Assert.NotEmpty(offered.HostKey);
    }
#else
    [Fact]
    public void AlgorithmsBehindTheSwitchesAreOffered()
    {
        SshAlgorithmPreferences offered = SshAlgorithms.Available(SshAlgorithms.Default(SshRole.Client));
        Assert.Equal(ClientKex, string.Join(',', offered.KeyExchange));
        Assert.Equal(Ciphers, string.Join(',', offered.Ciphers));
        Assert.Equal(Macs, string.Join(',', offered.Macs));
    }
#endif

    [Theory]
    [InlineData(SshRole.Client)]
    [InlineData(SshRole.Server)]
    public void TheFipsSetHasOnlyPlatformAlgorithms(SshRole role)
    {
        foreach (string name in Names(SshAlgorithms.Fips(role)))
        {
            Assert.DoesNotContain("diffie-hellman", name, StringComparison.Ordinal);
            Assert.DoesNotContain("sntrup", name, StringComparison.Ordinal);
            Assert.DoesNotContain("chacha20", name, StringComparison.Ordinal);
            Assert.DoesNotContain("25519", name, StringComparison.Ordinal);
            Assert.DoesNotContain("umac", name, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void NegotiationFailureNamesTheOptIn()
    {
        var error = new SshNegotiationException(SshAlgorithmCategory.Cipher, ["aes128-gcm@openssh.com"], ["aes128-cbc"], "aes128-cbc");
        Assert.Contains("+aes128-cbc", error.Message, StringComparison.Ordinal);
    }

    private static IEnumerable<string> Names(SshAlgorithmPreferences p) => [.. p.KeyExchange, .. p.HostKey, .. p.PublicKey, .. p.Ciphers, .. p.Macs];
}
