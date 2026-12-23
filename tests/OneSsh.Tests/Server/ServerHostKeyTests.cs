using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests.Server;

/// <summary><c>ssh</c> with <c>UpdateHostKeys</c> learns the announced keys only after checking the server's proofs.</summary>
[Collection(nameof(ServerProcessTests))]
public sealed class ServerHostKeyTests : IDisposable
{
    private readonly SshRig _rig = new();

    public void Dispose() => _rig.Dispose();

    private static string Base64(ISigningKey key) => Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(key.PublicKey).Blob.Span);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientLearnsTheUpcomingKeys(bool announce)
    {
        using ISigningKey ecdsa = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        using ISigningKey rsa = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        SshServerSettings settings = _rig.Settings(new SshSessionPolicy { AllowExec = true }) with
        {
            UpcomingHostKeys = [new SshHostKey(ecdsa), new SshHostKey(rsa)],
            AnnounceHostKeys = announce,
            Exec = (_, _) => Task.FromResult(0),
        };
        await using SshServerListener listener = await SshRig.ListenAsync(settings);
        int port = listener.LocalEndPoint.Port;
        string knownHosts = _rig.PathOf("known_hosts-rotating");
        File.WriteAllText(knownHosts, $"[127.0.0.1]:{port} {File.ReadAllText(_rig.PathOf("host.pub"))}");

        SshRig.Client client = _rig.Start(port, knownHosts, ["-o", "UpdateHostKeys=yes"], ["x"]);
        client.Process.StandardInput.Close();
        SshRig.Ran ran = await client.ExitAsync();

        Assert.True(ran.Code == 0, ran.Log);
        string known = File.ReadAllText(knownHosts);
        Assert.True(known.Contains(Base64(ecdsa), StringComparison.Ordinal) == announce, ran.Log);
        Assert.True(known.Contains(Base64(rsa), StringComparison.Ordinal) == announce, ran.Log);
        Assert.DoesNotContain(_rig.Audit.Events, e => e is SshRefusalAudit);
    }
}
