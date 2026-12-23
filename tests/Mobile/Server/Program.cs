// The OneSsh server the phone apps connect to. It listens on loopback only, makes its own test keys in the given folder and
// writes what the app needs to <folder>/config.b64. It runs until killed.
// Usage: server <directory> <host name as the app sees this machine>
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

string directory = Path.GetFullPath(args[0]);
Directory.CreateDirectory(directory);

string Key(string name, params string[] type)
{
    string path = Path.Combine(directory, name);
    File.Delete(path);
    File.Delete(path + ".pub");
    using Process keygen = Process.Start("ssh-keygen", ["-q", "-N", "", "-C", "test " + name, "-f", path, .. type])!;
    keygen.WaitForExit();
    return keygen.ExitCode == 0 ? path : throw new InvalidOperationException("ssh-keygen failed");
}

SshPublicKey Public(string path) => SshPublicKey.ParseAuthorizedKey(File.ReadAllText(path + ".pub").Trim());

var hostKeys = new Dictionary<string, string>
{
    ["ed25519"] = Key("host_ed25519", "-t", "ed25519"),
    ["ecdsa"] = Key("host_ecdsa", "-t", "ecdsa", "-b", "256"),
    ["ecdsa384"] = Key("host_ecdsa384", "-t", "ecdsa", "-b", "384"),
    ["ecdsa521"] = Key("host_ecdsa521", "-t", "ecdsa", "-b", "521"),
    ["rsa"] = Key("host_rsa", "-t", "rsa", "-b", "3072"),
};
var userKeys = new Dictionary<string, string>
{
    ["ed25519"] = Key("user_ed25519", "-t", "ed25519"),
    ["ecdsa"] = Key("user_ecdsa", "-t", "ecdsa", "-b", "256"),
    ["rsa"] = Key("user_rsa", "-t", "rsa", "-b", "3072"),
};
string other = Key("other", "-t", "ed25519");
string appHost = Key("app_host", "-t", "ed25519");
string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
string authorized = string.Concat(userKeys.Values.Select(k => File.ReadAllText(k + ".pub")));

var echo = new TcpListener(IPAddress.Loopback, 0);
echo.Start();
int echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;
_ = Task.Run(async () =>
{
    while (true)
    {
        TcpClient client = await echo.AcceptTcpClientAsync();
        _ = Task.Run(async () =>
        {
            using (client)
            {
                await client.GetStream().CopyToAsync(client.GetStream());
            }
        });
    }
});

// Everything this build can serve, so that each algorithm the app has finds its match.
SshAlgorithmPreferences legacy = SshAlgorithms.Legacy(SshRole.Server);
SshAlgorithmPreferences client = SshAlgorithms.Legacy(SshRole.Client);
SshAlgorithmPreferences algorithms = SshAlgorithms.Available(legacy with
{
    KeyExchange = [.. legacy.KeyExchange.Concat(client.KeyExchange).Concat(SshAlgorithms.Fips(SshRole.Server).KeyExchange).Distinct()],
    Compression = ["none", "zlib@openssh.com", "zlib"],
});

// ssh-keygen makes no DSA keys any more, so there is none to serve: the app lists ssh-dss as not tried.
algorithms = algorithms with { HostKey = algorithms.HostKey.Remove("ssh-dss") };

var keys = hostKeys.Values.Select(k => SshHostKey.FromFile(k)).ToArray();
await using SshServerListener server = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
{
    HostKeys = [.. keys],
    AnnounceHostKeys = false,
    Algorithms = algorithms,
    Authenticator = SshAuthenticators.Any(
        SshAuthenticators.AuthorizedKeys((user, _) => new(user == "smoke" ? authorized : null)),
        SshAuthenticators.Password((user, given, _) => new(user == "smoke" && CryptographicOperations.FixedTimeEquals(given.Span, Encoding.UTF8.GetBytes(password))
            ? new SshPrincipal(user) : null))),
    Policy = new SshSessionPolicy { AllowExec = true, LocalForwarding = [new SshForwardRule("127.0.0.1", echoPort)] },
    // Many connections come from one address in quick succession.
    ServerLimits = new SshServerLimits { MaxStartupsBegin = 100 },
    Exec = async (session, cancellationToken) =>
    {
        Console.WriteLine($"exec {session.Command} from {session.RemoteEndPoint}");
        switch (session.Command)
        {
            case "cat":
                await session.StandardInput.CopyToAsync(session.StandardOutput, cancellationToken);
                return 0;
            case "fail":
                await session.StandardError.WriteAsync("failing as asked"u8.ToArray(), cancellationToken);
                return 3;
            case { } command when command.StartsWith("echo ", StringComparison.Ordinal):
                await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(command[5..]), cancellationToken);
                return 0;
            default:
                return 127;
        }
    },
});

string Fingerprint(string path) => Public(path).Fingerprint;
string Base64(string path) => Convert.ToBase64String(File.ReadAllBytes(path));
var config = new List<string>
{
    "host=" + args[1],
    "port=" + server.LocalEndPoint.Port,
    "echo=" + echoPort,
    "password=" + password,
    "server.algorithms=" + string.Join(',', algorithms.KeyExchange.Concat(algorithms.HostKey).Concat(algorithms.Ciphers).Concat(algorithms.Macs).Concat(algorithms.Compression)),
    "other=" + string.Join(' ', File.ReadAllText(other + ".pub").Split(' ').Take(2)),
    "fingerprint.other=" + Fingerprint(other),
    "key.host=" + Base64(appHost),
};
config.AddRange(hostKeys.Select(k => $"fingerprint.{k.Key}={Fingerprint(k.Value)}"));
config.AddRange(userKeys.Select(k => $"key.{k.Key}={Base64(k.Value)}"));
string file = Path.Combine(directory, "config.b64");
File.WriteAllText(file + ".new", Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join('\n', config))));
File.Move(file + ".new", file, overwrite: true);
Console.WriteLine($"listening on {server.LocalEndPoint}");
await server.Completion;
