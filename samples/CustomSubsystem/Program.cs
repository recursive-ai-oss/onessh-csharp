// Shows: a subsystem of your own, a protocol of the application's on an SSH channel, with its server and its client.
// Both run here over loopback, with keys made for the run.
using System.Net;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

using ISigningKey hostKey = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
using ISigningKey userKey = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
string authorizedKey = SshPublicKey.FromPublicKeyInfo(userKey.PublicKey).ToAuthorizedKey();

var settings = new SshServerSettings
{
    HostKeys = [new SshHostKey(hostKey)],
    Authenticator = SshAuthenticators.AuthorizedKeys((user, _) => ValueTask.FromResult(user == "demo" ? authorizedKey : null)),

    // The subsystem is the only thing this principal may start: no shell, no command, no forwarding.
    Policy = new SshSessionPolicy { Subsystems = ["uppercase"] },
}.WithSubsystem("uppercase", async (session, cancellationToken) =>
{
    using var reader = new StreamReader(session.StandardInput, leaveOpen: true);
    while (await reader.ReadLineAsync(cancellationToken) is { } line)
    {
        await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(line.ToUpperInvariant() + "\n"), cancellationToken);
    }

    return 0;
});

await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);

await using SshConnection connection = await SshConnection.ConnectAsync(new SshClientSettings
{
    Host = "127.0.0.1",
    Port = listener.LocalEndPoint.Port,
    UserName = "demo",
    Credentials = [SshCredential.Key(userKey)],
    HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(hostKey.PublicKey)),
});

await using SshSession session = await connection.OpenSubsystemAsync("uppercase");
await session.StandardInput.WriteAsync("hello\nsubsystem\n"u8.ToArray());
await session.StandardInput.DisposeAsync(); // end of input
using var answers = new StreamReader(session.StandardOutput);
Console.Write(await answers.ReadToEndAsync());
SshExit exit = await session.WaitForExitAsync();
return exit.Status ?? 255;
