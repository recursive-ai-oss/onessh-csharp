// Shows: a local port forwarded through a jump host, with every setting in code and no configuration file.
using System.Net;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;

if (args is not [string jumpUri, string targetUri, string keyFile, string knownHosts, string listenPort, string host, string port])
{
    Console.Error.WriteLine(
        "usage: JumpForward ssh://user@jump[:port] ssh://user@target[:port] key-file known-hosts listen-port host port");
    return 2;
}

using SshPublicKeyCredential key = SshCredential.PrivateKeyFile(keyFile);
ISshHostKeyVerifier verifier = SshHostKeyVerifiers.KnownHosts(knownHosts);
SshClientSettings target = SshClientSettings.For(targetUri, verifier, key) with
{
    JumpHosts = [SshClientSettings.For(jumpUri, verifier, key)],
};
await using SshConnection connection = await SshConnection.ConnectAsync(target);
await using SshForward forward = await connection.ForwardLocalAsync(
    new IPEndPoint(IPAddress.Loopback, int.Parse(listenPort)), host, int.Parse(port));
Console.WriteLine($"127.0.0.1:{forward.BoundPort} leads to {host}:{port}. Ctrl+C stops.");

var interrupted = new TaskCompletionSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    interrupted.TrySetResult();
};

// Completion faults when the connection is lost.
await await Task.WhenAny(forward.Completion, interrupted.Task);
return 0;
