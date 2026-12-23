using System.Collections.Immutable;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using OneSsh.Tests;
using OneSsh.Tests.Server;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Cryptography;

namespace RecursiveAI.OneSsh.Tests.Legacy;

/// <summary>Under the FIPS set nothing runs outside the platform's module: no managed ML-KEM, no Ed25519.</summary>
public class FipsTests
{
    [Fact]
    public void TheFipsHybridUsesThePlatformsMlKemAndTheDefaultOneDoesNot()
    {
        Assert.SkipUnless(MLKem.IsSupported, "The platform has no ML-KEM.");
        Assert.Equal("PlatformKem", KemOf("mlkem768nistp256-sha256"));
        Assert.Equal("ManagedKem", KemOf("mlkem768x25519-sha256"));

        // Which implementation a client holds shows nowhere but in the object itself.
        static string KemOf(string name)
        {
            using ClientKeyExchange exchange = KeyExchangeMethod.Create(name).CreateClient();
            return exchange.GetType().GetField("_kem", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(exchange)!.GetType().Name;
        }
    }

    // Host key rotation is the one place a connection signs and verifies with keys it did not negotiate.
    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    public async Task HostKeyRotationLeavesAloneTheKeysTheSettingsForbid(bool fipsClient, bool fipsServer, bool learnsEd25519)
    {
        using ISigningKey inUse = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        using ISigningKey next = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP384), ownsKey: true);
        using ISigningKey edwards = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(inUse)],
            UpcomingHostKeys = [new SshHostKey(edwards), new SshHostKey(next)],
            Authenticator = SshAuthenticators.Password((user, _, _) => new(new SshPrincipal(user))),
            Policy = new SshSessionPolicy { AllowExec = true },
            Algorithms = fipsServer ? SshAlgorithms.Fips(SshRole.Server) : SshAlgorithms.Default(SshRole.Server),
        };
        await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);
        int port = listener.LocalEndPoint.Port;
        string directory = Directory.CreateTempSubdirectory("onessh-fips-").FullName;
        try
        {
            string file = Path.Combine(directory, "known_hosts");
            File.WriteAllText(file, $"[127.0.0.1]:{port} {Line(inUse)}\n");
            await using SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = port,
                UserName = "alice",
                Credentials = [SshCredential.Password("secret")],
                HostKeyVerifier = SshHostKeyVerifiers.KnownHostsUpdating(file),
                Algorithms = fipsClient ? SshAlgorithms.Fips(SshRole.Client) : SshAlgorithms.Default(SshRole.Client),
            }).WaitAsync(Servers.Patience);
            await SshRig.Until(() => File.ReadAllText(file).Contains(Line(next), StringComparison.Ordinal), "the next key");
            Assert.Equal(learnsEd25519, File.ReadAllText(file).Contains(Line(edwards), StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

        static string Line(ISigningKey key) => SshPublicKey.FromPublicKeyInfo(key.PublicKey).ToAuthorizedKey();
    }

    [Fact]
    public void AFipsClientAndAPeerWithoutApprovedAlgorithmsFailWithTheTypedError()
    {
        TestPeer client = TestPeer.Client(o => o with { Algorithms = SshAlgorithms.Fips(SshRole.Client) });
        TestPeer server = TestPeer.Server(o => o with { Algorithms = SshAlgorithms.Default(SshRole.Server) with { KeyExchange = ["curve25519-sha256"] } });
        Wire.Connect(client, server);
        SshNegotiationException error = Assert.IsType<SshNegotiationException>(client.Error);
        Assert.Equal((SshAlgorithmCategory.KeyExchange, "curve25519-sha256"), (error.Category, error.OptIn));
        // The Ed25519 host key is missing too, and is named in the same breath.
        Assert.Contains("the configured algorithms leave them out", error.Message, StringComparison.Ordinal);
        Assert.Contains("Add(\"curve25519-sha256\", \"ssh-ed25519\")", error.Message, StringComparison.Ordinal);
    }
}
