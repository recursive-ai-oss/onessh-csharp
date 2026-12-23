using System.Threading;
using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;

namespace OneSsh.Tests;

/// <summary>Throwaway keys and host certificates, made for the run.</summary>
internal sealed class TestSigner : IDisposable
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TestSigner()
    {
        ECParameters p = _key.ExportParameters(false);
        using var w = new SshWriter();
        w.WriteString("ecdsa-sha2-nistp256");
        w.WriteString("nistp256");
        w.WriteString([4, .. p.Q.X!, .. p.Q.Y!]);
        Public = SshPublicKey.Parse(w.Written);
    }

    public SshPublicKey Public { get; }

    public void Dispose() => _key.Dispose();

    public SshCertificate Certify(
        SshPublicKey key, string[]? principals = null, uint type = 2, ulong after = 1000, ulong before = 2000,
        string? criticalOption = null, bool breakSignature = false)
    {
        using var w = new SshWriter();
        w.WriteString("ecdsa-sha2-nistp256-cert-v01@openssh.com");
        w.WriteString(new byte[32]);
        var fields = new SshReader(key.Blob.Span, "key");
        fields.ReadString();
        w.WriteString(fields.ReadString());
        w.WriteString(fields.ReadString());
        w.WriteUInt64(1);
        w.WriteUInt32(type);
        w.WriteString("test");
        using (var names = new SshWriter())
        {
            foreach (string principal in principals ?? ["host.example"])
            {
                names.WriteString(principal);
            }

            w.WriteString(names.Written);
        }

        w.WriteUInt64(after);
        w.WriteUInt64(before);
        using (var options = new SshWriter())
        {
            if (criticalOption is not null)
            {
                options.WriteString(criticalOption);
                options.WriteString("");
            }

            w.WriteString(options.Written);
        }

        w.WriteString("");
        w.WriteString("");
        w.WriteString(Public.Blob.Span);
        byte[] signature = _key.SignData(w.Written, HashAlgorithmName.SHA256);
        if (breakSignature)
        {
            signature[^1] ^= 1;
        }

        using var inner = new SshWriter();
        inner.WriteMpint(signature.AsSpan(0, 32));
        inner.WriteMpint(signature.AsSpan(32));
        using var outer = new SshWriter();
        outer.WriteString("ecdsa-sha2-nistp256");
        outer.WriteString(inner.Written);
        w.WriteString(outer.Written);
        return SshCertificate.Parse(w.Written);
    }

    public static SshPublicKey NewKey()
    {
        using var signer = new TestSigner();
        return signer.Public;
    }
}

internal static class KnownHostsFixtures
{
    public static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1500);

    public static string Line(SshPublicKey key) => $"{key.TypeName} {Convert.ToBase64String(key.Blob.Span)}";

    public static SshHostKeyContext Context(SshPublicKey key, string host = "host.example", int port = 22, SshCertificate? certificate = null) =>
        new(host, port, key, certificate) { Time = Now };

    public static SshHostKeyDecision Verify(this ISshHostKeyVerifier verifier, SshHostKeyContext context)
    {
        ValueTask<SshHostKeyDecision> pending = verifier.VerifyAsync(context, CancellationToken.None);
        return pending.IsCompleted ? pending.Result : pending.AsTask().GetAwaiter().GetResult();
    }

    /// <summary>Runs <c>ssh-keygen</c>, or skips the test when there is none. <c>ONESSH_SSH_KEYGEN</c> picks one.</summary>
    public static string SshKeygen(params string[] arguments)
    {
        string program = Environment.GetEnvironmentVariable("ONESSH_SSH_KEYGEN") ?? "ssh-keygen";
        var start = new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true, RedirectStandardError = true };
        Process? process = null;
        try
        {
            process = Process.Start(start);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Assert.Skip("ssh-keygen is not installed");
        }

        using (process)
        {
            Task<string> error = process!.StandardError.ReadToEndAsync();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            _ = error.Result;
            return output;
        }
    }
}

internal sealed class TempDirectory : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("onessh-test-").FullName;

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public string Write(string name, string content)
    {
        System.IO.File.WriteAllText(File(name), content);
        return File(name);
    }

    public void Dispose() => Directory.Delete(Path, recursive: true);
}
