using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace RecursiveAI.OneSsh.Benchmarks;

/// <summary>Unprivileged OpenSSH servers on loopback ports, with keys of their own in a scratch directory: a quiet one that is
/// measured, and a verbose one whose log shows what a client negotiated.</summary>
internal static class TestServer
{
    private const string Algorithms = """
        KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
        Ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc
        MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1-etm@openssh.com,hmac-sha1
        HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512
        """;

    private static readonly (string Name, string Type, string Bits)[] HostKeys =
    [
        ("ssh-ed25519", "ed25519", "256"), ("ecdsa-sha2-nistp256", "ecdsa", "256"), ("ecdsa-sha2-nistp384", "ecdsa", "384"),
        ("ecdsa-sha2-nistp521", "ecdsa", "521"), ("rsa-sha2-256", "rsa", "3072"),
    ];

    private static readonly object Gate = new();
    private static readonly List<Process> Running = [];
    private static readonly Dictionary<string, string> Fingerprints = new(StringComparer.Ordinal);
    private static string? _directory;
    private static int _port;
    private static int _loggedPort;

    public static string OpenSsh => Environment.GetEnvironmentVariable("ONESSH_OPENSSH")
        ?? throw new InvalidOperationException("Set ONESSH_OPENSSH to an OpenSSH installation (tools/peers/openssh.sh builds one).");

    public static string Directory => Start();

    public static string UserKey => Path.Combine(Directory, "user_key");

    public static int Port
    {
        get
        {
            Start();
            return _port;
        }
    }

    public static int LoggedPort
    {
        get
        {
            Start();
            return _loggedPort;
        }
    }

    public static string LogFile => Path.Combine(Directory, "logged.log");

    /// <summary>The <c>SHA256:</c> fingerprint of the host key a signature algorithm uses.</summary>
    public static string Fingerprint(string hostKeyAlgorithm)
    {
        Start();
        return Fingerprints[hostKeyAlgorithm == "rsa-sha2-512" ? "rsa-sha2-256" : hostKeyAlgorithm];
    }

    public static string HostKeyFile(string hostKeyAlgorithm) => Path.Combine(Directory, "host_" + hostKeyAlgorithm);

    public static string Run(string program, params string[] arguments)
    {
        var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0 ? output + error : throw new InvalidOperationException($"{program} failed: {error}");
    }

    public static void Stop()
    {
        lock (Gate)
        {
            foreach (Process process in Running)
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }

            Running.Clear();
            if (_directory is not null)
            {
                System.IO.Directory.Delete(_directory, recursive: true);
                _directory = null;
            }
        }
    }

    private static string Start()
    {
        lock (Gate)
        {
            if (_directory is not null)
            {
                return _directory;
            }

            string directory = System.IO.Directory.CreateTempSubdirectory("onessh-bench-").FullName;
            string keygen = Path.Combine(OpenSsh, "bin", "ssh-keygen");
            var keys = new StringBuilder();
            foreach ((string name, string type, string bits) in HostKeys)
            {
                string file = Path.Combine(directory, "host_" + name);
                Run(keygen, "-q", "-t", type, "-b", bits, "-N", "", "-C", "benchmark host key", "-f", file);
                Fingerprints[name] = Run(keygen, "-l", "-f", file + ".pub").Split(' ')[1];
                keys.Append("HostKey ").Append(file).Append('\n');
            }

            Run(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "benchmark user key", "-f", Path.Combine(directory, "user_key"));
            _port = Listen(directory, "quiet", keys.ToString(), "ERROR");
            _loggedPort = Listen(directory, "logged", keys.ToString(), "DEBUG1");
            _directory = directory;
            return directory;
        }
    }

    private static int Listen(string directory, string name, string hostKeys, string logLevel)
    {
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        string config = Path.Combine(directory, name + "_config");
        File.WriteAllText(config,
            $"Port {port}\nListenAddress 127.0.0.1\n{hostKeys}PidFile {directory}/{name}.pid\nAuthorizedKeysFile {directory}/user_key.pub\n"
            + "StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMaxSessions 200\nMaxStartups 200\n"
            + $"PerSourcePenalties no\nLogLevel {logLevel}\n{Algorithms}\n");
        Process process = Process.Start(new ProcessStartInfo(Path.Combine(OpenSsh, "sbin", "sshd"))
        {
            ArgumentList = { "-f", config, "-D", "-E", Path.Combine(directory, name + ".log") },
        })!;
        Running.Add(process);
        for (int attempt = 0; attempt < 100; attempt++)
        {
            try
            {
                using var probe = new TcpClient();
                probe.Connect(IPAddress.Loopback, port);
                return port;
            }
            catch (SocketException) when (!process.HasExited)
            {
                Thread.Sleep(100);
            }
        }

        throw new InvalidOperationException("sshd did not start: " + File.ReadAllText(Path.Combine(directory, name + ".log")));
    }
}
