using System.Collections.Immutable;
using System.Globalization;
using System.Net.Sockets;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Cli;

/// <summary><c>onessh keyscan host ...</c>: the host keys servers present, as <c>known_hosts</c> lines. Nothing is trusted or
/// authenticated: compare the keys with the server's owner before using them.</summary>
internal static class KeyScanCommand
{
    public static async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        var hosts = new List<string>();
        int port = 22;
        TimeSpan timeout = TimeSpan.FromSeconds(5);
        string types = "rsa,ecdsa,ed25519";

        var reader = new ArgumentReader(args, flags: "v", valued: "ptT");
        while (reader.TryRead(out Argument argument))
        {
            switch (argument.Letter)
            {
                case null:
                    hosts.Add(argument.Value!);
                    break;
                case 'p':
                    port = OptionLines.Port(argument.Value!);
                    break;
                case 't':
                    types = argument.Value!;
                    break;
                case 'T':
                    timeout = int.TryParse(argument.Value, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds)
                        && seconds is > 0 and <= 3600
                            ? TimeSpan.FromSeconds(seconds)
                            : throw new UsageException($"\"{argument.Value}\" is not a number of seconds.");
                    break;
                case 'v':
                    Report.Verbose = true;
                    break;
            }
        }

        if (hosts.Count == 0)
        {
            throw new UsageException("keyscan needs a host.");
        }

        List<ImmutableArray<string>> wanted = [];
        foreach (string type in types.Split(','))
        {
            wanted.Add(type.ToLowerInvariant() switch
            {
                "rsa" => ["rsa-sha2-512", "rsa-sha2-256"],
                "ecdsa" => ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
                "ed25519" => ["ssh-ed25519"],
                _ => throw new UsageException($"\"{type}\" is not a key type: rsa, ecdsa or ed25519."),
            });
        }

        bool found = false;
        foreach (string given in hosts)
        {
            string host = given is ['[', .., ']'] ? given[1..^1] : given;
            foreach (ImmutableArray<string> algorithms in wanted)
            {
                try
                {
                    if (await ScanAsync(host, port, algorithms, timeout).ConfigureAwait(false) is var (scanned, key))
                    {
                        // The name the line is for: an address as the connection wrote it.
                        string name = port == 22 ? scanned : $"[{scanned}]:{port}";
                        Console.Out.Write($"{Report.Clean(name)} {key.ToAuthorizedKey().TrimEnd()}\n");
                        found = true;
                    }
                }
                catch (SshNegotiationException ex)
                {
                    // The server has no key of this type.
                    Report.Debug($"{host}: {ex.Message}");
                }
                catch (Exception ex) when (Report.IsExpected(ex))
                {
                    // It cannot be reached or does not speak SSH: the other types would fare no better.
                    Report.Error($"{host}: {ex.Message}");
                    break;
                }
            }
        }

        return found ? 0 : 1;
    }

    private static async Task<(string Host, SshPublicKey Key)?> ScanAsync(string host, int port, ImmutableArray<string> algorithms, TimeSpan timeout)
    {
        SshPublicKey? presented = null;
        var settings = new SshClientSettings
        {
            Host = host,
            Port = port,
            UserName = "keyscan",

            // The key is all that is wanted: refusing it ends the connection before any login.
            HostKeyVerifier = SshHostKeyVerifiers.Callback((context, _) =>
            {
                presented = context.HostKey;
                return new(new SshHostKeyDecision(SshHostKeyStatus.Unknown));
            }),
            Algorithms = SshAlgorithms.Default(SshRole.Client) with { HostKey = algorithms },
            ConnectTimeout = timeout,
        };
        using var deadline = new CancellationTokenSource(timeout);
        try
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(settings, deadline.Token).ConfigureAwait(false);
        }
        catch (SshHostKeyException) when (presented is not null)
        {
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            throw new TimeoutException($"No host key within {timeout.TotalSeconds} seconds.");
        }

        return presented is null ? null : (settings.Host, presented);
    }
}
