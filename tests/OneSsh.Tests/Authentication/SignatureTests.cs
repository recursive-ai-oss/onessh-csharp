using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol.Authentication;

namespace OneSsh.Tests;

/// <summary>Signature blobs and signed data, checked against what ssh-keygen writes and reads.</summary>
public class SignatureTests
{
    public static TheoryData<string> Fixtures => ["test_ed25519", "test_ecdsa256", "test_ecdsa384", "test_ecdsa521", "test_rsa"];

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void SignaturesMadeBySshKeygenVerify(string name)
    {
        // PROTOCOL.sshsig: the file wraps an ordinary SSH public key and signature blob.
        string armor = File.ReadAllText(TestKeys.Fixture(name + ".sshsig"));
        byte[] file = Convert.FromBase64String(string.Concat(armor.Split('\n').Where(l => l.Length > 0 && l[0] != '-')));
        var reader = new SshReader(file.AsSpan(6), "SSHSIG");
        Assert.Equal(1u, reader.ReadUInt32());
        var key = SshPublicKey.Parse(reader.ReadString());
        string space = reader.ReadAscii();
        reader.ReadString();
        string hash = reader.ReadAscii();
        byte[] signature = reader.ReadString().ToArray();
        byte[] data = SshsigData(space, hash, File.ReadAllBytes(TestKeys.Fixture("message.txt")));
        string algorithm = new SshReader(signature, "signature").ReadAscii();

        Assert.True(SshSignatures.Verify(key, algorithm, data, signature));
        data[^1] ^= 1;
        Assert.False(SshSignatures.Verify(key, algorithm, data, signature));
    }

    // A key is a point from the peer, and platforms report one off the curve in different ways.
    [Theory]
    [InlineData("nistp256", 32)]
    [InlineData("nistp384", 48)]
    [InlineData("nistp521", 66)]
    public void AKeyOffTheCurveVerifiesNothing(string curve, int size)
    {
        byte[] point = new byte[1 + (2 * size)];
        point[0] = 4;
        point[size] = 1;
        point[^1] = 1;
        using var blob = new SshWriter();
        blob.WriteString("ecdsa-sha2-" + curve);
        blob.WriteString(curve);
        blob.WriteString(point);
        var key = SshPublicKey.Parse(blob.Written);

        using var inner = new SshWriter();
        inner.WriteMpint([1]);
        inner.WriteMpint([1]);
        using var signature = new SshWriter();
        signature.WriteString("ecdsa-sha2-" + curve);
        signature.WriteString(inner.Written);

        Assert.False(SshSignatures.Verify(key, "ecdsa-sha2-" + curve, [1, 2, 3], signature.Written));
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public async Task SshKeygenAcceptsSignaturesMadeHere(string name)
    {
        using ISigningKey key = TestKeys.Read(name);
        SshPublicKeyCredential credential = SshCredential.Key(key);
        byte[] message = File.ReadAllBytes(TestKeys.Fixture("message.txt"));
        string algorithm = name == "test_rsa" ? "rsa-sha2-256" : credential.PublicKey.TypeName;
        byte[] signature = await credential.SignAsync(algorithm, SshsigData("file", "sha512", message));

        using var writer = new SshWriter();
        writer.WriteRaw("SSHSIG"u8);
        writer.WriteUInt32(1);
        writer.WriteString(credential.PublicKey.Blob.Span);
        writer.WriteString("file");
        writer.WriteString("");
        writer.WriteString("sha512");
        writer.WriteString(signature);
        string path = Path.Combine(Path.GetTempPath(), $"onessh-{Guid.NewGuid():N}.sshsig");
        await File.WriteAllTextAsync(path, $"-----BEGIN SSH SIGNATURE-----\n{Convert.ToBase64String(writer.Written)}\n-----END SSH SIGNATURE-----\n");
        try
        {
            var start = new ProcessStartInfo("ssh-keygen", ["-Y", "check-novalidate", "-n", "file", "-s", path])
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            Process process;
            try
            {
                process = Process.Start(start)!;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                Assert.Skip("ssh-keygen is not installed.");
                return;
            }

            using (process)
            {
                await process.StandardInput.BaseStream.WriteAsync(message);
                process.StandardInput.Close();
                string errors = await process.StandardError.ReadToEndAsync();
                string output = await process.StandardOutput.ReadToEndAsync();
                await process.WaitForExitAsync();
                Assert.True(process.ExitCode == 0, output + errors);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void SignedDataIsTheRequestBehindTheSessionIdentifier()
    {
        byte[] session = [1, 2];
        var method = new PublicKeyAuthMethod("a", new byte[] { 3 }, ServerHostKey: new byte[] { 4 });
        byte[] expected =
        [
            0, 0, 0, 2, 1, 2,
            50,
            0, 0, 0, 1, (byte)'u',
            0, 0, 0, 1, (byte)'s',
            0, 0, 0, 35, .. "publickey-hostbound-v00@openssh.com"u8,
            1,
            0, 0, 0, 1, (byte)'a',
            0, 0, 0, 1, 3,
            0, 0, 0, 1, 4,
        ];
        Assert.Equal(expected, SshSignatures.PublicKeySignedData(session, "u", "s", method));

        byte[] hostBased =
        [
            0, 0, 0, 2, 1, 2,
            50,
            0, 0, 0, 1, (byte)'u',
            0, 0, 0, 1, (byte)'s',
            0, 0, 0, 9, .. "hostbased"u8,
            0, 0, 0, 1, (byte)'a',
            0, 0, 0, 1, 3,
            0, 0, 0, 1, (byte)'h',
            0, 0, 0, 1, (byte)'c',
        ];
        Assert.Equal(hostBased, SshSignatures.HostBasedSignedData(session, "u", "s", "a", [3], "h", "c"));
    }

    [Theory]
    [InlineData("ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519")]
    [InlineData("rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-512")]
    [InlineData("sk-ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com")]
    [InlineData("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")]
    public void CertificateAlgorithmNames(string certificate, string plain)
    {
        Assert.Equal(plain, SshSignatures.BaseAlgorithm(certificate));
        Assert.Equal(certificate, SshSignatures.CertificateAlgorithm(plain));
    }

    // PROTOCOL.u2f "webauthn-sk-ecdsa-sha2-nistp256@openssh.com": the browser's client data is signed instead of the message.
    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    public void WebAuthnSignatureVerifiesAndNeedsUserPresence(byte flags, bool valid)
    {
        const string Algorithm = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
        using var device = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECPoint q = device.ExportParameters(false).Q;
        using var blob = new SshWriter();
        blob.WriteString("sk-ecdsa-sha2-nistp256@openssh.com");
        blob.WriteString("nistp256");
        blob.WriteString((byte[])[4, .. q.X!, .. q.Y!]);
        blob.WriteString("ssh:");
        var key = SshPublicKey.Parse(blob.Written);
        byte[] data = [1, 2, 3];
        byte[] clientData = System.Text.Encoding.ASCII.GetBytes(
            $"{{\"type\":\"webauthn.get\",\"challenge\":\"{System.Buffers.Text.Base64Url.EncodeToString(data)}\",\"origin\":\"https://example.test\"}}");
        byte[] signed = [.. SHA256.HashData("ssh:"u8), flags, 0, 0, 0, 7, .. SHA256.HashData(clientData)];
        byte[] raw = device.SignData(signed, HashAlgorithmName.SHA256);
        using var numbers = new SshWriter();
        numbers.WriteMpint(raw.AsSpan(0, 32));
        numbers.WriteMpint(raw.AsSpan(32));
        using var signature = new SshWriter();
        signature.WriteString(Algorithm);
        signature.WriteString(numbers.Written);
        signature.WriteByte(flags);
        signature.WriteUInt32(7);
        signature.WriteString("https://example.test");
        signature.WriteString(clientData);
        signature.WriteString("");

        Assert.True(SshSignatures.Fits(key, Algorithm));
        Assert.Equal(valid, SshSignatures.Verify(key, Algorithm, data, signature.Written));
        Assert.True(SshSignatures.Verify(key, Algorithm, data, signature.Written, out byte? signedFlags));
        Assert.Equal(flags, signedFlags);
        Assert.False(SshSignatures.Verify(key, "sk-ecdsa-sha2-nistp256@openssh.com", data, signature.Written));
        Assert.False(SshSignatures.Verify(key, Algorithm, [1, 2, 4], signature.Written));
    }

    [Fact]
    public async Task ADsaKeyFileSignsSshDss()
    {
        // A key made for this test: macOS can read DSA keys but not make them.
        using var dsa = DSA.Create();
        dsa.ImportFromPem("""
            -----BEGIN PRIVATE KEY-----
            MIIBSgIBADCCASsGByqGSM44BAEwggEeAoGBAJmDRvVdBNZI2ghks16a13TqM4F9
            wn/U7zS7p+/2RnijvENsNCz5OH35YKVrrxoDlHSHsDVbGyBocLgAgaecPjJ75Hk6
            orzwvsJPDNoGDkMVln4o+pD7hseAZ8cB0Ssvt33TbPtX04801dDYu5bfQNmjm6uX
            T5/JNYRScoStWxCbAhUAsCPj7j8vdgks9VdCFXc0PIqoFL0CgYBWK85foKz6iSwm
            UzeIaZkYneB7HtW/ecH745MVzXcsV+XbU2svEn3wdqmRV/9eoqXrsG3Pp4wvq+O+
            X2r557SO3swvunpaVnJqa1R+2AEcsqR3YlOzPOYOFcSWhADNM8UgCDOIrDr0BRqa
            BuMSyNofSyyfBYPJwvutcCnXgFhimgQWAhQBE/XAegK2uOdW2HX+vyNJWtL9mQ==
            -----END PRIVATE KEY-----
            """);
        using ISigningKey key = (ISigningKey)SshKeyFile.Read(System.Text.Encoding.ASCII.GetBytes(dsa.ExportPkcs8PrivateKeyPem()));
        SshPublicKeyCredential credential = SshCredential.Key(key);
        Assert.Equal("ssh-dss", credential.PublicKey.TypeName);
        byte[] signature = await credential.SignAsync("ssh-dss", new byte[] { 1, 2 });

        Assert.True(SshSignatures.Verify(credential.PublicKey, "ssh-dss", [1, 2], signature));
        Assert.False(SshSignatures.Verify(credential.PublicKey, "ssh-dss", [1, 3], signature));
        Assert.False(SshSignatures.Verify(credential.PublicKey, "ssh-dss", [1, 2], signature.AsSpan(0, signature.Length - 1)));

        // Encrypted, with the public key beside it: opened only when it first signs.
        string path = Path.Combine(Path.GetTempPath(), $"onessh-{Guid.NewGuid():N}.pem");
        await File.WriteAllTextAsync(path, dsa.ExportEncryptedPkcs8PrivateKeyPem("words", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));
        await File.WriteAllTextAsync(path + ".pub", "ssh-dss " + Convert.ToBase64String(credential.PublicKey.Blob.Span) + "\n");
        try
        {
            SshPublicKeyCredential deferred = SshCredential.PrivateKeyFile(path, _ => ValueTask.FromResult<char[]?>("words".ToCharArray()));
            using var opened = (IDisposable)deferred.SigningKey;
            byte[] later = await deferred.SignAsync("ssh-dss", new byte[] { 1, 2 });
            Assert.True(SshSignatures.Verify(deferred.PublicKey, "ssh-dss", [1, 2], later));
        }
        finally
        {
            File.Delete(path);
            File.Delete(path + ".pub");
        }
    }

    // PROTOCOL.u2f: a security key signs SHA256(application) || flags || counter || SHA256(message).
    [Theory]
    [InlineData(1, true)]
    [InlineData(5, true)]
    [InlineData(0, false)]
    public void SecurityKeySignatureNeedsUserPresence(byte flags, bool valid)
    {
        using var device = Ed25519PrivateKey.Generate();
        using var blob = new SshWriter();
        blob.WriteString("sk-ssh-ed25519@openssh.com");
        blob.WriteString(SshCredential.Key(PrivateKey.FromEd25519(device)).PublicKey.Ed25519Key.Span);
        blob.WriteString("ssh:");
        var key = SshPublicKey.Parse(blob.Written);

        byte[] message = [1, 2, 3];
        var signed = new byte[69];
        SHA256.HashData("ssh:"u8, signed);
        signed[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(signed.AsSpan(33), 7);
        SHA256.HashData(message, signed.AsSpan(37));

        using var signature = new SshWriter();
        signature.WriteString("sk-ssh-ed25519@openssh.com");
        signature.WriteString(PrivateKey.FromEd25519(device).Sign(signed, SignatureSpec.Ed25519()));
        signature.WriteByte(flags);
        signature.WriteUInt32(7);

        Assert.Equal(valid, SshSignatures.Verify(key, "sk-ssh-ed25519@openssh.com", message, signature.Written));
        Assert.False(SshSignatures.Verify(key, "sk-ssh-ed25519@openssh.com", [1], signature.Written));
        Assert.False(SshSignatures.Verify(key, "ssh-ed25519", message, signature.Written));
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public async Task DamagedSignaturesAreFalseNotExceptions(string name)
    {
        using ISigningKey key = TestKeys.Read(name);
        SshPublicKeyCredential credential = SshCredential.Key(key);
        string algorithm = name == "test_rsa" ? "rsa-sha2-256" : credential.PublicKey.TypeName;
        byte[] good = await credential.SignAsync(algorithm, new byte[] { 1 });
        var random = new Random(2);
        for (int i = 0; i < 300; i++)
        {
            byte[] bad = (byte[])good.Clone();
            int at = random.Next(bad.Length);
            bad[at] ^= (byte)random.Next(1, 256);
            if (i % 3 == 0)
            {
                bad = bad[..at];
            }

            // Only a change that leaves the integers alone, such as a length that still parses the same, may verify.
            Assert.False(SshSignatures.Verify(credential.PublicKey, algorithm, [1], bad), $"iteration {i}, offset {at}");
        }
    }

    [Fact]
    public void EncryptedKeyFilesNeedTheirPassphrase()
    {
        using ISigningKey key = TestKeys.Read("test_ed25519_encrypted", "test passphrase");
        Assert.NotNull(key.PublicKey);
        Assert.Throws<RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException>(() => TestKeys.Read("test_ed25519_encrypted"));
        Assert.Throws<RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException>(() => TestKeys.Read("test_ed25519_encrypted", "wrong"));
        Assert.Throws<SshParseException>(() => SshKeyFile.Read("not a key"u8));
        Assert.Throws<SshParseException>(() => SshKeyFile.Read("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"u8));
    }

    private static byte[] SshsigData(string space, string hash, byte[] message)
    {
        using var writer = new SshWriter();
        writer.WriteRaw("SSHSIG"u8);
        writer.WriteString(space);
        writer.WriteString("");
        writer.WriteString(hash);
        writer.WriteString(hash == "sha256" ? SHA256.HashData(message) : SHA512.HashData(message));
        return writer.ToArray();
    }
}
