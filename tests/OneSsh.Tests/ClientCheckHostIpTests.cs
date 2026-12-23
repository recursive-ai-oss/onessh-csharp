using System.Net;
using System.Threading;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Tests.Configuration;

namespace RecursiveAI.OneSsh.Tests;

/// <summary><c>CheckHostIP yes</c>: what the verifier of a configured connection makes of the address, as observed with OpenSSH
/// 10.6. A test server is on loopback, where the address is not checked, so the address is given here.</summary>
public sealed class ClientCheckHostIpTests : IDisposable
{
    private const string Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOERnFWRYOd2bCeJeDA1BbzK5oDJ7R4frDRvxi5SoKqd";
    private const string Other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";

    private readonly ConfigHome _home = new();

    private string File_ => Path.Combine(_home.Home, ".ssh", "known_hosts");

    public void Dispose() => _home.Dispose();

    private async Task<SshHostKeyDecision> VerifyAsync(string file, string checking = "yes", string address = "192.0.2.7")
    {
        _home.Write(File_, file);
        SshHostConfiguration host = await _home.ResolveAsync(
            $"CheckHostIP yes\nUpdateHostKeys no\nStrictHostKeyChecking {checking}\nUserKnownHostsFile {File_}\nGlobalKnownHostsFile none\n");
        var known = ConfigConnection.HostKeys(host);
        ISshHostKeyVerifier verifier = ConfigConnection.CheckingAddress(host, known, known);
        var context = new SshHostKeyContext("h1", 2222, SshPublicKey.ParseAuthorizedKey(Key), null)
        {
            Peer = new IPEndPoint(IPAddress.Parse(address), 2222),
        };
        return await verifier.VerifyAsync(context, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task ATrustedKeyIsAddedUnderAnAddressThatHasNone()
    {
        Assert.Equal(SshHostKeyStatus.Trusted, (await VerifyAsync($"[h1]:2222 {Key}\n")).Status);
        Assert.Equal($"[h1]:2222 {Key}\n[192.0.2.7]:2222 {Key}\n", File.ReadAllText(File_));
    }

    [Theory]
    [InlineData("yes", SshHostKeyStatus.Mismatch)]
    [InlineData("accept-new", SshHostKeyStatus.Mismatch)]
    [InlineData("no", SshHostKeyStatus.Trusted)]
    public async Task AnotherKeyForTheAddressIsRefusedUnlessCheckingIsOff(string checking, SshHostKeyStatus expected)
    {
        string file = $"[h1]:2222 {Key}\n[192.0.2.7]:2222 {Other}\n";
        Assert.Equal(expected, (await VerifyAsync(file, checking)).Status);
        Assert.Equal(file, File.ReadAllText(File_));
    }

    [Fact]
    public async Task ANewNameIsNotRecordedForAKeyTheAddressContradicts()
    {
        string file = $"[192.0.2.7]:2222 {Other}\n";
        Assert.Equal(SshHostKeyStatus.Mismatch, (await VerifyAsync(file, "accept-new")).Status);
        Assert.Equal(file, File.ReadAllText(File_));
    }

    [Fact]
    public async Task TheAddressAloneTrustsNothingButARevocationForItCounts()
    {
        Assert.Equal(SshHostKeyStatus.Unknown, (await VerifyAsync($"[192.0.2.7]:2222 {Key}\n")).Status);
        Assert.Equal(SshHostKeyStatus.Revoked, (await VerifyAsync($"[h1]:2222 {Key}\n@revoked [192.0.2.7]:2222 {Key}\n")).Status);
    }

    [Theory]
    [InlineData("127.0.0.2")]
    [InlineData("::1")]
    public async Task LoopbackIsNotChecked(string address)
    {
        Assert.Equal(SshHostKeyStatus.Trusted, (await VerifyAsync($"[h1]:2222 {Key}\n", address: address)).Status);
        Assert.Equal($"[h1]:2222 {Key}\n", File.ReadAllText(File_));
    }
}
