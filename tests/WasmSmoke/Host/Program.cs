using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

// Usage: host <published wwwroot> <scratch directory>. Needs ONESSH_OPENSSH (an installation with bin/ and sbin/) and
// ONESSH_BROWSER (a headless Chromium). Everything listens on loopback and every file is in the scratch directory.
if (args.Length != 2)
{
    Console.Error.WriteLine("usage: <published wwwroot> <scratch directory>");
    return 2;
}

string openssh = Required("ONESSH_OPENSSH");
string browser = Required("ONESSH_BROWSER");
string root = Path.GetFullPath(args[0]);
string directory = Path.GetFullPath(args[1]);
if (Directory.Exists(directory))
{
    Directory.Delete(directory, recursive: true);
}

Directory.CreateDirectory(directory);

// Keys made for this run.
string Key(string name, params string[] extra)
{
    string path = Path.Combine(directory, name);
    string[] kind = extra.Length == 0 ? ["-t", "ed25519"] : extra;
    Run(Path.Combine(openssh, "bin", "ssh-keygen"), ["-q", .. kind, .. kind.Contains("-N") ? Array.Empty<string>() : ["-N", ""], "-C", "test " + name, "-f", path]);
    return path;
}

string hostEd25519 = Key("host_ed25519");
string[] hostKeys =
[
    hostEd25519,
    Key("host_ecdsa256", "-t", "ecdsa", "-b", "256"),
    Key("host_ecdsa384", "-t", "ecdsa", "-b", "384"),
    Key("host_ecdsa521", "-t", "ecdsa", "-b", "521"),
    Key("host_rsa", "-t", "rsa", "-b", "3072"),
];
string ca = Key("ca");
var users = new Dictionary<string, string>
{
    ["ed25519"] = Key("user_ed25519"),
    ["encrypted"] = Key("user_encrypted", "-t", "ed25519", "-N", "test passphrase"),
    ["ecdsa"] = Key("user_ecdsa", "-t", "ecdsa", "-b", "256"),
    ["rsa"] = Key("user_rsa", "-t", "rsa", "-b", "3072"),
    ["chacha"] = Key("user_chacha", "-t", "ed25519", "-N", "test passphrase", "-Z", "chacha20-poly1305@openssh.com"),
};
string certified = Key("user_certified");
string user = Environment.UserName;
string keygen = Path.Combine(openssh, "bin", "ssh-keygen");
Run(keygen, ["-q", "-s", ca, "-I", "test user", "-n", user, "-V", "-5m:+1h", certified + ".pub"]);
Run(keygen, ["-q", "-s", ca, "-I", "test host", "-h", "-n", "test-server", "-V", "-5m:+1h", hostEd25519 + ".pub"]);
users["certified"] = certified;

File.WriteAllText(Path.Combine(directory, "authorized_keys"),
    string.Concat(users.Where(u => u.Key != "certified").Select(u => File.ReadAllText(u.Value + ".pub"))));
int sshdPort = FreePort();
string sshdConfig = Path.Combine(directory, "sshd_config");
File.WriteAllText(sshdConfig, string.Join('\n',
[
    $"Port {sshdPort}",
    "ListenAddress 127.0.0.1",
    .. hostKeys.Select(k => "HostKey " + k),
    $"HostCertificate {hostEd25519}-cert.pub",
    $"TrustedUserCAKeys {ca}.pub",
    $"PidFile {directory}/sshd.pid",
    $"AuthorizedKeysFile {directory}/authorized_keys",
    "StrictModes no",
    "UsePAM no",
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "PerSourcePenalties no",
    "MaxStartups 100",
    "Ciphers +aes128-cbc,aes256-cbc",
    "MACs +hmac-sha1",
    "KexAlgorithms +diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512",
    "LogLevel DEBUG1",
    "",
]));

var sshdLog = new StringBuilder();
var sshdStart = new ProcessStartInfo(Path.Combine(openssh, "sbin", "sshd"), ["-f", sshdConfig, "-D", "-e"]) { RedirectStandardError = true };
sshdStart.Environment.Remove("SSH_AUTH_SOCK");
sshdStart.Environment.Remove("DISPLAY");
using Process sshd = Process.Start(sshdStart)!;
sshd.ErrorDataReceived += (_, e) =>
{
    lock (sshdLog)
    {
        sshdLog.AppendLine(e.Data);
    }
};
sshd.BeginErrorReadLine();

// sshd run by an ordinary user cannot check passwords, so a OneSsh server does the password-like methods.
using var hostKey = SshKeyFile.Read(File.ReadAllBytes(Key("host_onessh")));
var exec = new SshSessionPolicy { AllowExec = true };
await using SshServerListener onessh = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), new SshServerSettings
{
    HostKeys = [new SshHostKey(hostKey)],
    Authenticator = new TestUsers(),
    Policy = exec,
    Exec = async (session, cancellationToken) =>
    {
        await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes($"{session.UserName} ran: {session.Command}"), cancellationToken);
        return 0;
    },
});

var config = new StringBuilder();
config.Append("user ").Append(user).Append('\n');
foreach ((string name, string path) in users)
{
    config.Append("key.").Append(name).Append(' ').Append(Convert.ToBase64String(File.ReadAllBytes(path))).Append('\n');
}

config.Append("fingerprints.sshd ").Append(string.Join(',', hostKeys.Select(Fingerprint))).Append('\n');
config.Append("certificate.user ").Append(File.ReadAllText(certified + "-cert.pub").Trim()).Append('\n');
config.Append("ca ").Append(File.ReadAllText(ca + ".pub").Trim()).Append('\n');
config.Append("fingerprint.sshd ").Append(Fingerprint(hostEd25519)).Append('\n');
config.Append("fingerprint.onessh ").Append(Fingerprint(Path.Combine(directory, "host_onessh"))).Append('\n');

// The configuration holds private keys that log in as this user, so it sits behind a path only the browser is told.
string secret = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
var done = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
var closes = new List<string>();

WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
await using WebApplication app = builder.Build();
app.UseWebSockets();
app.UseStaticFiles(new StaticFileOptions { FileProvider = new PhysicalFileProvider(root), ServeUnknownFileTypes = true });
app.MapGet($"/{secret}/config", () => config.ToString());
app.MapPost($"/{secret}/log", async (HttpRequest request) =>
{
    using var reader = new StreamReader(request.Body);
    Console.WriteLine("browser: " + await reader.ReadToEndAsync());
});
app.MapPost($"/{secret}/done", (int failures) =>
{
    done.TrySetResult(failures);
});
app.Map($"/{secret}/ssh", async (HttpContext context) =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }

    using WebSocket web = await context.WebSockets.AcceptWebSocketAsync();
    string mode = context.Request.Query["mode"].ToString();
    int port = context.Request.Query["to"] == "onessh" ? onessh.LocalEndPoint.Port : sshdPort;
    string outcome = await RelayAsync(web, port, mode, context);
    lock (closes)
    {
        closes.Add(outcome);
    }
});
await app.StartAsync();
string address = app.Urls.First();

// A profile, home and runtime directory of its own: nothing of the user's is read or written.
string profile = Path.Combine(directory, "browser");
var start = new ProcessStartInfo(browser,
[
    "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--disable-component-update", "--disable-sync", "--password-store=basic", "--use-mock-keychain",
    "--user-data-dir=" + Path.Combine(profile, "profile"),
    $"{address}/index.html#{secret}",
])
{
    RedirectStandardOutput = true,
    RedirectStandardError = true,
};
foreach (string name in new[] { "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR" })
{
    start.Environment[name] = Directory.CreateDirectory(Path.Combine(profile, name)).FullName;
}

start.Environment.Remove("DISPLAY");
start.Environment.Remove("WAYLAND_DISPLAY");
start.Environment.Remove("DBUS_SESSION_BUS_ADDRESS");
start.Environment.Remove("SSH_AUTH_SOCK");

int result;
using (Process chrome = Process.Start(start)!)
{
    var browserLog = new StringBuilder();
    chrome.OutputDataReceived += (_, e) => Append(browserLog, e.Data);
    chrome.ErrorDataReceived += (_, e) => Append(browserLog, e.Data);
    chrome.BeginOutputReadLine();
    chrome.BeginErrorReadLine();
    try
    {
        result = await done.Task.WaitAsync(TimeSpan.FromMinutes(8)) == 0 ? 0 : 1;
    }
    catch (TimeoutException)
    {
        Console.WriteLine("FAIL the browser did not finish in time");
        result = 1;
    }
    finally
    {
        chrome.Kill(entireProcessTree: true);
        await chrome.WaitForExitAsync();
        File.WriteAllText(Path.Combine(directory, "browser.log"), browserLog.ToString());
    }
}

await app.StopAsync(new CancellationToken(canceled: false));
sshd.Kill(entireProcessTree: true);
await sshd.WaitForExitAsync();
File.WriteAllText(Path.Combine(directory, "sshd.log"), sshdLog.ToString());

// What the server negotiated on the first connection, in its own words.
foreach (string line in sshdLog.ToString().Split('\n').Where(l => l.Contains("kex: ", StringComparison.Ordinal)).Take(3))
{
    Console.WriteLine("sshd: " + line.Trim());
}

lock (closes)
{
    foreach (IGrouping<string, string> group in closes.GroupBy(c => c))
    {
        Console.WriteLine($"relay: {group.Count()} sockets {group.Key}");
    }
}

Console.WriteLine(result == 0 ? "PASS" : "FAIL");
return result;

// Relays binary messages and TCP both ways, cutting what goes to the browser into pieces of random sizes: SSH must not care.
async Task<string> RelayAsync(WebSocket web, int port, string mode, HttpContext context)
{
    using var tcp = new TcpClient { NoDelay = true };
    await tcp.ConnectAsync(IPAddress.Loopback, port);
    NetworkStream stream = tcp.GetStream();
    using var stop = new CancellationTokenSource();
    Task<string> up = Task.Run(async () =>
    {
        var buffer = new byte[64 * 1024];
        try
        {
            while (true)
            {
                WebSocketReceiveResult received = await web.ReceiveAsync(buffer, stop.Token);
                if (received.MessageType == WebSocketMessageType.Close)
                {
                    tcp.Client.Shutdown(SocketShutdown.Send);
                    return $"closed by the browser with status {(int?)received.CloseStatus}";
                }

                await stream.WriteAsync(buffer.AsMemory(0, received.Count), stop.Token);
            }
        }
        catch (Exception e) when (e is WebSocketException or IOException or OperationCanceledException or SocketException or ObjectDisposedException)
        {
            return "lost by the browser";
        }
    });

    var chunk = new byte[64 * 1024];
    long sent = 0;
    try
    {
        if (mode == "flood")
        {
            for (int i = 0; i < 256; i++)
            {
                await web.SendAsync(chunk, WebSocketMessageType.Binary, true, context.RequestAborted);
            }
        }

        while (true)
        {
            int count = await stream.ReadAsync(chunk.AsMemory(0, Random.Shared.Next(1, chunk.Length)));
            if (count == 0)
            {
                await web.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, context.RequestAborted);
                break;
            }

            // Now and then a few bytes on their own.
            int first = Random.Shared.Next(8) == 0 ? Math.Min(count, 3) : count;
            await web.SendAsync(chunk.AsMemory(0, first), WebSocketMessageType.Binary, true, context.RequestAborted);
            if (first < count)
            {
                await web.SendAsync(chunk.AsMemory(first, count - first), WebSocketMessageType.Binary, true, context.RequestAborted);
            }

            sent += count;
            if (sent > 2 * 1024 * 1024 && mode is "drop" or "error" or "normal")
            {
                if (mode == "drop")
                {
                    context.Abort();
                }
                else
                {
                    await web.CloseOutputAsync(mode == "error" ? WebSocketCloseStatus.InternalServerError : WebSocketCloseStatus.NormalClosure,
                        null, context.RequestAborted);
                }

                break;
            }
        }
    }
    catch (Exception e) when (e is WebSocketException or IOException or OperationCanceledException or SocketException or ObjectDisposedException)
    {
        // The browser went away, or closed first.
    }

    tcp.Close();
    try
    {
        return $"(mode {mode}) {await up.WaitAsync(TimeSpan.FromSeconds(5))}";
    }
    catch (TimeoutException)
    {
        await stop.CancelAsync();
        return $"(mode {mode}) {await up}";
    }
}

string Fingerprint(string path) => SshPublicKey.ParseAuthorizedKey(File.ReadAllText(path + ".pub")).Fingerprint;

static string Required(string name) =>
    Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : throw new InvalidOperationException($"Set {name}.");

static void Run(string program, string[] arguments)
{
    using Process process = Process.Start(new ProcessStartInfo(program, arguments))!;
    process.WaitForExit();
    if (process.ExitCode != 0)
    {
        throw new InvalidOperationException($"{program} exited with {process.ExitCode}");
    }
}

static int FreePort()
{
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    return ((IPEndPoint)listener.LocalEndpoint).Port;
}

static void Append(StringBuilder log, string? line)
{
    lock (log)
    {
        log.AppendLine(line);
    }
}

/// <summary>Test users of the OneSsh server: a password, a question and a user who needs nothing.</summary>
internal sealed class TestUsers : ISshAuthenticator
{
    public System.Collections.Immutable.ImmutableArray<string> Methods => ["password", "keyboard-interactive"];

    public ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
    {
        SshAuthenticationResult accept = SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName));
        return ValueTask.FromResult(attempt switch
        {
            SshNoneAttempt when attempt.UserName == "guest" => accept,
            SshPasswordAttempt password when password.Password.Span.SequenceEqual("test password"u8) && attempt.UserName == "browser" => accept,
            SshKeyboardInteractiveAttempt { Responses: null } => SshAuthenticationResult.Prompt("test", "", new RecursiveAI.OneSsh.Messages.SshPrompt("answer: ", false)),
            SshKeyboardInteractiveAttempt { Responses: [var answer] } when answer.Span.SequenceEqual("test answer"u8) => accept,
            _ => SshAuthenticationResult.Reject,
        });
    }
}
