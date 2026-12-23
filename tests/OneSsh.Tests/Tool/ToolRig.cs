using System.Diagnostics;
using System.Net;
using System.Text;
using System.Threading;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Server;
using RecursiveAI.OneSsh.Terminal;
using RecursiveAI.OneSsh.Tests.Terminal;

namespace RecursiveAI.OneSsh.Tests.Tool;

/// <summary>A scratch home, a server in this process, and the built tool to run against it. The tool gets its own <c>HOME</c>
/// and no ssh-agent, so nothing of the user's is read.</summary>
internal sealed class ToolRig : IAsyncDisposable
{
    public const string Password = "open sesame";

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private SshServerListener? _listener;

    private ToolRig()
    {
        Directory = System.IO.Directory.CreateTempSubdirectory("onessh-tool-").FullName;
        System.IO.Directory.CreateDirectory(PathOf(".ssh"));
    }

    public string Directory { get; }

    /// <summary>Added to the tool's environment.</summary>
    public Dictionary<string, string> Variables { get; } = [];

    public string KnownHosts => PathOf(".ssh/known_hosts");

    public int Port => _listener!.LocalEndPoint.Port;

    public string PathOf(string name) => Path.Combine(Directory, name);

    public static async Task<ToolRig> StartAsync(string? banner = null)
    {
        var rig = new ToolRig();
        using var hostKey = OneCrypto.Primitives.Ed25519PrivateKey.Generate();
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(OneCrypto.Keys.PrivateKey.FromEd25519(OneCrypto.Primitives.Ed25519PrivateKey.FromSeed(Seed), ownsKey: true))],
            Authenticator = SshAuthenticators.Any(
                SshAuthenticators.AuthorizedKeys(rig.PathOf("authorized_keys")),
                SshAuthenticators.Password((user, password, _) =>
                    new(Encoding.UTF8.GetString(password.Span) == Password ? new SshPrincipal(user) : null))),
            Policy = new SshSessionPolicy { AllowExec = true, AllowShell = true, AllowPty = true },
            Exec = ExecAsync,
            Banner = banner,
            Shell = ShellAsync,
        };
        rig._listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings);
        return rig;
    }

    private static readonly byte[] Seed = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

    /// <summary>Writes a user key as <c>.ssh/id_ed25519</c> and lets it log in.</summary>
    public void AddKey(string passphrase = "")
    {
        using var key = OneCrypto.Primitives.Ed25519PrivateKey.Generate();
        using var info = OneCrypto.Pkcs.PrivateKeyInfo.FromEd25519(key);
        SshPrivateKey file = SshPrivateKey.Create(info, "test key", passphrase);
        Secret(".ssh/id_ed25519", file.ToPem());
        Secret("authorized_keys", file.PublicKey.ToAuthorizedKey() + "\n");
    }

    public void Secret(string name, string text)
    {
        File.WriteAllText(PathOf(name), text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(PathOf(name), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    /// <summary>Stops the server and closes its connections.</summary>
    public Task StopServerAsync() => _listener!.StopAsync();

    /// <summary>The destination and what reaches it.</summary>
    public string[] To(params string[] command) => ["-p", Port.ToString(System.Globalization.CultureInfo.InvariantCulture), "tester@127.0.0.1", .. command];

    public static (string Host, string Tool) Executable()
    {
        (string host, _, _) = TerminalHarness.Probe();
        return (host, Path.Combine(AppContext.BaseDirectory, "RecursiveAI.OneSsh.Cli.dll"));
    }

    public Process Start(params string[] args) => Start(args, agentSocket: null, ignoringHangup: false);

    public Process Start(string[] args, string? agentSocket, bool ignoringHangup)
    {
        (string host, string tool) = Executable();
        var start = new ProcessStartInfo(host)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = Directory,
        };

        // A new session has no controlling terminal, so nothing can be asked, whatever runs the tests.
        if (OperatingSystem.IsLinux())
        {
            start.FileName = "setsid";
            start.ArgumentList.Add("--wait");
            start.ArgumentList.Add(host);
        }

        // As nohup starts a program; the shell becomes the tool, so the process is still the tool's.
        if (ignoringHangup)
        {
            start.FileName = "/bin/sh";
            start.ArgumentList.Clear();
            foreach (string word in new[] { "-c", "trap '' HUP; exec \"$@\"", "sh", host })
            {
                start.ArgumentList.Add(word);
            }
        }

        start.ArgumentList.Add(tool);
        foreach (string argument in args)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment["HOME"] = Directory;
        start.Environment["USERPROFILE"] = Directory;
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("XDG_CONFIG_HOME");
        start.Environment.Remove("SSH_ASKPASS");
        start.Environment.Remove("DISPLAY");
        start.Environment.Remove("WAYLAND_DISPLAY");
        if (agentSocket is not null)
        {
            start.Environment["SSH_AUTH_SOCK"] = agentSocket;
        }

        foreach ((string name, string value) in Variables)
        {
            start.Environment[name] = value;
        }

        return Process.Start(start)!;
    }

    public async Task<(int Status, string Output, string Error)> RunAsync(string[] args, string input = "", string? agentSocket = null)
    {
        using Process process = Start(args, agentSocket, ignoringHangup: false);
        using var limit = new CancellationTokenSource(Patience);
        try
        {
            Task<string> output = process.StandardOutput.ReadToEndAsync(limit.Token);
            Task<string> error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.StandardInput.WriteAsync(input.AsMemory(), limit.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(limit.Token);
            return (process.ExitCode, await output, await error);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }

    /// <summary>Runs a shell script on a pseudo-terminal of its own, with <c>"$onessh"</c> standing for the tool.</summary>
    public async Task<ISshProcess> OnTerminalAsync(string script)
    {
        (string host, string tool) = Executable();
        var environment = new Dictionary<string, string>
        {
            ["HOME"] = Directory,
            ["DOTNET_ROOT"] = Path.GetDirectoryName(host)!,
        };
        string prelude = $"cd '{Directory}'; onessh() {{ '{host}' '{tool}' \"$@\"; }}; ";
        return await TerminalHarness.StartAsync(
            new SshProcessRequest
            {
                Command = Encoding.UTF8.GetBytes(prelude + script),
                Terminal = TerminalHarness.Pty(),
                Environment = environment,
            });
    }

    private static async Task<int> ExecAsync(SshSessionContext session, CancellationToken cancellationToken)
    {
        string[] words = session.Command!.Split(' ', 2);
        switch (words[0])
        {
            case "echo":
                await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes(words[1] + "\n"), cancellationToken);
                await session.StandardError.WriteAsync("on stderr\n"u8.ToArray(), cancellationToken);
                return 0;
            case "exit":
                return int.Parse(words[1], System.Globalization.CultureInfo.InvariantCulture);
            case "cat":
                await session.StandardInput.CopyToAsync(session.StandardOutput, cancellationToken);
                return 0;
            case "signal":
                session.ReportExitSignal("TERM");
                return 1;
            default:
                return 127;
        }
    }

    // Says ready, then answers until told to quit.
    private static async Task<int> ShellAsync(SshSessionContext session, CancellationToken cancellationToken)
    {
        await session.StandardOutput.WriteAsync(Encoding.UTF8.GetBytes($"ready terminal={session.Terminal is not null}\r\n"), cancellationToken);
        byte[] buffer = new byte[256];
        var seen = new StringBuilder();
        int read;
        while ((read = await session.StandardInput.ReadAsync(buffer, cancellationToken)) > 0)
        {
            seen.Append(Encoding.UTF8.GetString(buffer, 0, read));
            if (seen.ToString().Contains("quit", StringComparison.Ordinal))
            {
                return 5;
            }
        }

        return 6;
    }

    public async ValueTask DisposeAsync()
    {
        if (_listener is not null)
        {
            await _listener.DisposeAsync();
        }

        System.IO.Directory.Delete(Directory, recursive: true);
    }
}
