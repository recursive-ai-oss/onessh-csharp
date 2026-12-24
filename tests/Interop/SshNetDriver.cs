using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>
/// SSH.NET as a peer client, through its public API, with the command line of the other drivers (tools/peers/go/main.go). The
/// driver runs it as a process of its own.
/// </summary>
internal static class SshNetDriver
{
    public static int Run(string[] args)
    {
        if (args is ["version"])
        {
            Console.WriteLine($"SSH.NET {typeof(SshClient).Assembly.GetName().Version}");
            return 0;
        }

        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        int next = 1;
        while (next < args.Length && args[next].StartsWith('-'))
        {
            if (args[next] is "-compress" or "-x11")
            {
                options[args[next++]] = "";
            }
            else
            {
                options[args[next]] = args[next + 1];
                next += 2;
            }
        }

        string[] operation = args[next..];
        try
        {
            return Client(options, operation);
        }
#pragma warning disable CA1031 // Any failure is the peer's answer, reported to the harness.
        catch (Exception e)
#pragma warning restore CA1031
        {
            Console.Error.WriteLine($"sshnet: {e.GetType().Name}: {e.Message}");
            return 255;
        }
    }

    private static void Only<TValue>(IDictionary<string, TValue> offered, string name)
    {
        foreach (string other in offered.Keys.Where(k => k != name).ToArray())
        {
            offered.Remove(other);
        }
    }

    private static ConnectionInfo Connection(Dictionary<string, string> options)
    {
        string address = options["-addr"];
        int colon = address.LastIndexOf(':');
        string user = options["-user"];
        AuthenticationMethod method;
        switch (options["-auth"])
        {
            case "password":
                method = new PasswordAuthenticationMethod(user, options["-password"]);
                break;
            case "keyboard-interactive":
                var interactive = new KeyboardInteractiveAuthenticationMethod(user);
                interactive.AuthenticationPrompt += (_, e) =>
                {
                    foreach (AuthenticationPrompt prompt in e.Prompts)
                    {
                        prompt.Response = options["-password"];
                    }
                };
                method = interactive;
                break;
            default:
                PrivateKeyFile key = options.TryGetValue("-cert", out string? certificate)
                    ? new PrivateKeyFile(options["-key"], null, certificate)
                    : new PrivateKeyFile(options["-key"]);
                method = new PrivateKeyAuthenticationMethod(user, key);
                break;
        }

        var info = new ConnectionInfo(address[..colon], int.Parse(address[(colon + 1)..], System.Globalization.CultureInfo.InvariantCulture), user, method);
        if (options.TryGetValue("-kex", out string? kex))
        {
            Only(info.KeyExchangeAlgorithms, kex);
        }

        if (options.TryGetValue("-cipher", out string? cipher))
        {
            Only(info.Encryptions, cipher);
        }

        if (options.TryGetValue("-mac", out string? mac))
        {
            Only(info.HmacAlgorithms, mac);
        }

        if (options.TryGetValue("-hostkeyalg", out string? hostKey))
        {
            Only(info.HostKeyAlgorithms, hostKey);
        }

        if (options.ContainsKey("-compress"))
        {
            Only(info.CompressionAlgorithms, "zlib@openssh.com");
        }

        return info;
    }

    private static void Pin(BaseClient client, Dictionary<string, string> options) =>
        client.HostKeyReceived += (_, e) => e.CanTrust = "SHA256:" + e.FingerPrintSHA256 == options["-hostkey"];

    private static (string Host, uint Port) Address(string text)
    {
        int colon = text.LastIndexOf(':');
        return (text[..colon], uint.Parse(text[(colon + 1)..], System.Globalization.CultureInfo.InvariantCulture));
    }

    private static int Client(Dictionary<string, string> options, string[] operation)
    {
        if (operation[0] is "upload" or "download")
        {
            using var copy = new ScpClient(Connection(options), RemotePathTransformation.ShellQuote);
            Pin(copy, options);
            copy.Connect();
            if (operation[0] == "upload")
            {
                copy.Upload(new FileInfo(operation[1]), operation[2]);
            }
            else
            {
                copy.Download(operation[1], new FileInfo(operation[2]));
            }

            return 0;
        }

        using var client = new SshClient(Connection(options));
        Pin(client, options);
        client.Connect();
        using Stream input = Console.OpenStandardInput();
        using Stream output = Console.OpenStandardOutput();
        switch (operation[0])
        {
            case "exec":
                {
                    using SshCommand command = client.CreateCommand(operation[1]);
                    IAsyncResult run = command.BeginExecute();
                    using (Stream remote = command.CreateInputStream())
                    {
                        input.CopyTo(remote);
                    }

                    command.OutputStream.CopyTo(output);
                    command.EndExecute(run);
                    return command.ExitStatus ?? 255;
                }

            case "shell":
                {
                    using ShellStream shell = client.CreateShellStream("xterm", 80, 24, 800, 600, 4096);
                    var text = new MemoryStream();
                    input.CopyTo(text);
                    shell.Write(text.ToArray(), 0, (int)text.Length);
                    shell.Flush();
                    shell.CopyTo(output);
                    return 0;
                }

            case "local" or "remote" or "dynamic":
                {
                    (string host, uint port) = Address(operation[1]);
                    ForwardedPort forward;
                    if (operation[0] == "dynamic")
                    {
                        forward = new ForwardedPortDynamic(host, port);
                    }
                    else
                    {
                        (string toHost, uint toPort) = Address(operation[2]);
                        forward = operation[0] == "local"
                            ? new ForwardedPortLocal(host, port, toHost, toPort)
                            : new ForwardedPortRemote(IPAddress.Parse(host), port, IPAddress.Parse(toHost), toPort);
                    }

                    using (forward)
                    {
                        client.AddForwardedPort(forward);
                        forward.Start();
                        Console.WriteLine($"ready {host}:{port}");
                        input.CopyTo(Stream.Null);
                    }

                    return 0;
                }

            default:
                Console.Error.WriteLine("sshnet: unsupported operation " + operation[0]);
                return 3;
        }
    }
}
