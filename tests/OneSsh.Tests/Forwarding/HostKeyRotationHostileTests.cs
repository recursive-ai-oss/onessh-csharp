using System.Threading;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A scripted server that announces host keys it cannot prove, too many of them, or announces them to a connection
/// that must not record any.</summary>
public sealed class HostKeyRotationHostileTests : IDisposable
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);
    private readonly string _file = Path.Combine(Path.GetTempPath(), $"onessh-known-{Guid.NewGuid():N}");
    private readonly Ed25519PrivateKey _added = Ed25519PrivateKey.Generate();

    private SshPublicKey Added => Ed25519(_added);

    public void Dispose()
    {
        _added.Dispose();
        File.Delete(_file);
        File.Delete(_file + ".lock");
    }

    [Theory]
    [InlineData("good")]
    [InlineData("forged")]
    [InlineData("wrong session")]
    [InlineData("missing")]
    [InlineData("trailing")]
    [InlineData("refused")]
    public async Task OnlyAProofOfEveryNewKeyIsRecorded(string proof)
    {
        string before = Known(FakeEngine.HostKey);
        File.WriteAllText(_file, before);
        (SshConnection connection, FakeEngine engine) = await ConnectAsync(SshHostKeyVerifiers.KnownHostsUpdating(_file));
        Announce(engine, FakeEngine.HostKey, Added);
        await UntilAsync(() => !engine.Globals.IsEmpty);
        var asked = Assert.IsType<HostKeysProveRequest>(Assert.Single(engine.Globals));
        Assert.Equal(Added.Blob.ToArray(), Assert.Single(asked.HostKeys).ToArray());

        using var signer = Ed25519PrivateKey.Generate();
        using var data = new SshWriter();
        data.WriteString("hostkeys-prove-00@openssh.com"u8);
        data.WriteString(proof == "wrong session" ? [9] : engine.SessionId.Span);
        data.WriteString(Added.Blob.Span);
        using var signature = new SshWriter();
        signature.WriteString("ssh-ed25519"u8);
        signature.WriteString(PrivateKey.FromEd25519(proof == "forged" ? signer : _added).Sign(data.Written, SignatureSpec.Ed25519()));
        using var reply = new SshWriter();
        if (proof != "missing")
        {
            reply.WriteString(signature.Written);
        }

        if (proof == "trailing")
        {
            reply.WriteString(signature.Written);
        }

        engine.Post(new GlobalReplyReceived(proof != "refused", reply.Written.ToArray()));
        Assert.Equal("ok", await RunAsync(connection, engine));
        await connection.DisposeAsync().AsTask().WaitAsync(Patience);
        Assert.Equal(proof == "good" ? before + Known(Added) : before, File.ReadAllText(_file));
    }

    [Theory]
    [InlineData("too many")]
    [InlineData("too long")]
    [InlineData("without the key in use")]
    [InlineData("pin")]
    [InlineData("pin combined")]
    [InlineData("strict file")]
    [InlineData("insecure")]
    [InlineData("revoked elsewhere")]
    public async Task NothingIsAskedFor(string why)
    {
        string before = Known(FakeEngine.HostKey);
        File.WriteAllText(_file, before);
        string revoked = _file + ".revoked";
        File.WriteAllText(revoked, "@revoked " + Known(Added));
        ISshHostKeyVerifier updating = SshHostKeyVerifiers.KnownHostsUpdating(_file);
        ISshHostKeyVerifier verifier = why switch
        {
            "pin" => SshHostKeyVerifiers.PublicKey(FakeEngine.HostKey),
            "pin combined" => SshHostKeyVerifiers.Combine(SshHostKeyVerifiers.PublicKey(FakeEngine.HostKey), updating),
            "strict file" => SshHostKeyVerifiers.KnownHosts(_file),
            "insecure" => SshHostKeyVerifiers.Combine(SshHostKeyVerifiers.AcceptAnyInsecure(), updating),
            "revoked elsewhere" => SshHostKeyVerifiers.KnownHostsUpdating(_file, revoked),
            _ => updating,
        };
        (SshConnection connection, FakeEngine engine) = await ConnectAsync(verifier);
        SshPublicKey[] keys = why switch
        {
            "too many" => [FakeEngine.HostKey, .. Enumerable.Repeat(Added, 32)],
            "without the key in use" => [Added],
            _ => [FakeEngine.HostKey, Added],
        };
        if (why == "too long")
        {
            engine.Post(new GlobalRequestReceived(new HostKeysRequest([FakeEngine.HostKey.Blob.ToArray(), new byte[9000]]), false));
        }
        else
        {
            Announce(engine, keys);
        }

        Assert.Equal("ok", await RunAsync(connection, engine));
        await connection.DisposeAsync().AsTask().WaitAsync(Patience);
        Assert.Empty(engine.Globals);
        Assert.Equal(before, File.ReadAllText(_file));
        File.Delete(revoked);
    }

    [Fact]
    public async Task TheFirstConnectionToAHostRecordsOnlyTheKeyItUsed()
    {
        (SshConnection connection, FakeEngine engine) = await ConnectAsync(SshHostKeyVerifiers.AcceptNew(_file));
        Announce(engine, FakeEngine.HostKey, Added);
        Assert.Equal("ok", await RunAsync(connection, engine));
        await connection.DisposeAsync().AsTask().WaitAsync(Patience);
        Assert.Empty(engine.Globals);
        Assert.Equal(Known(FakeEngine.HostKey), File.ReadAllText(_file));
    }

    private static string Known(SshPublicKey key) => $"example.test {key.TypeName} {Convert.ToBase64String(key.Blob.Span)}\n";

    private static SshPublicKey Ed25519(Ed25519PrivateKey key)
    {
        using var writer = new SshWriter();
        writer.WriteString("ssh-ed25519"u8);
        writer.WriteString(key.PublicKey.ToArray());
        return SshPublicKey.Parse(writer.Written.ToArray());
    }

    private static void Announce(FakeEngine engine, params SshPublicKey[] keys) =>
        engine.Post(new GlobalRequestReceived(new HostKeysRequest([.. keys.Select(k => (ReadOnlyMemory<byte>)k.Blob.ToArray())]), false));

    // A command after the announcement shows that the connection still works, and that the event was read.
    private static async Task<string> RunAsync(SshConnection connection, FakeEngine engine)
    {
        engine.OnStart = (channel, _) =>
        {
            channel.StdoutBytes = "ok"u8.ToArray();
            channel.Finish = c =>
            {
                c.Exit(0);
                c.Close();
            };
        };
        return (await connection.RunAsync("x").WaitAsync(Patience)).StandardOutput;
    }

    private static async Task<(SshConnection, FakeEngine)> ConnectAsync(ISshHostKeyVerifier verifier)
    {
        var engine = new FakeEngine();
        var settings = new SshClientSettings { Host = "example.test", UserName = "u", HostKeyVerifier = verifier };
        SshConnection connection = await SshConnection.ConnectAsync(engine, new LoopbackStream(), settings, default).WaitAsync(Patience);
        engine.Driver = connection.Driver;
        return (connection, engine);
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(Patience);
        while (!condition())
        {
            await Task.Delay(10, deadline.Token);
        }
    }
}
