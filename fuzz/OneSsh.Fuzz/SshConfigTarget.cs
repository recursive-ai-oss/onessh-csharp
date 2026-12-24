using System.Net;
using System.Text;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client.Configuration;

namespace OneSsh.Fuzz;

/// <summary>The <c>ssh_config</c> parser and resolver over a file that may include itself and one other. Nothing but the typed
/// configuration error may be thrown, and nothing is read or run.</summary>
internal static class SshConfigTarget
{
    private static readonly SshConfigRequest Request = new()
    {
        Host = "host.example",
        LocalUserName = "u",
        LocalUserId = "1000",
        LocalHostName = "box.example",
        HomeDirectory = "/fuzz/home",
        SystemConfigDirectory = "/fuzz/etc",
        Files = [new SshConfigFile("/fuzz/home/.ssh/config")],
        Environment = static _ => "v",
        LocalAddresses = [IPAddress.Loopback],
        RunMatchCommand = static (_, _) => new(true),
    };

    public static void Run(ReadOnlySpan<byte> data)
    {
        string text = Encoding.UTF8.GetString(data);
        var files = new Dictionary<string, string> { ["/fuzz/home/.ssh/config"] = text, ["/fuzz/home/.ssh/i"] = text };
        try
        {
            // Nothing here waits, so the task is complete when it returns.
            new ConfigResolver(Request, default, files).ResolveAsync().GetAwaiter().GetResult();
        }
        catch (SshConfigurationException)
        {
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "jump-token"), "User u\nProxyJump %k\n");
        File.WriteAllText(
            Path.Combine(directory, "blocks"),
            "Host h* !x\n  User \"a b\" # c\nMatch final host *.example user u exec \"x %h\"\n  Port=22\nInclude i\n");
        File.WriteAllText(
            Path.Combine(directory, "values"),
            "Ciphers ^aes256-gcm@openssh.com\nHostKeyAlgorithms -ssh-*\nLocalForward [::1]:1 h:2\nProxyJump a@b:1,c\n"
            + "ProxyCommand nc %h %p\nUserKnownHostsFile ~/k ${X}/%C\nSendEnv A -B*\nSetEnv A=%n\nRekeyLimit 1G 1h\n"
            + "Match localnetwork 127.0.0.0/8 tagged \"\"\n  Hostname %h.x\n");
    }
}
