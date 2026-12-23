using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>
/// <c>matrix --peers DIR --work DIR --out FILE [--peer a,b] [--direction client|server] [--match text] [--retry-failed] [--list]</c>.
/// Writes one JSON line per row as it ends, skips rows that already have a line, and ends with counts per peer and direction. The
/// exit status is 1 when any row failed.
/// </summary>
internal static class Matrix
{
    private static readonly string[] Unsupported =
        ["Bad SSH2", "Bad key types", "does not support", "Couldn't agree a", "is not a valid", "no allowed algorithm", "Unsupported", "Unknown cipher", "Unknown MAC", "Bad ", "unsupported"];

    public static async Task<int> RunAsync(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++)
        {
            options[args[i]] = args[i] is "--retry-failed" or "--list" ? "" : args[++i];
        }

        string root = Path.GetFullPath(options["--peers"]);

        // Unix socket paths are short, so the work directory should be too.
        string work = Path.GetFullPath(options.GetValueOrDefault("--work") ?? Path.Combine(Path.GetTempPath(), "interop"));
        string results = Path.GetFullPath(options.GetValueOrDefault("--out") ?? Path.Combine(work, "results.jsonl"));
        // Dropbear reads no authorized_keys under a directory its group may write.
        foreach (string directory in (string[])[work, Path.Combine(work, "r")])
        {
            Directory.CreateDirectory(directory);
            File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }


        string keygen = Path.Combine(root, "openssh-10.6p2", "bin", "ssh-keygen");
        if (File.Exists(keygen))
        {
            Lab.SshKeygen = keygen;
        }

        List<Peer> peers = Peer.Find(root);
        if (options.TryGetValue("--peer", out string? names))
        {
            peers = [.. peers.Where(p => names.Split(',').Contains(p.Name))];
        }

        IEnumerable<Row> rows = Row.All(peers)
            .Where(r => !options.TryGetValue("--direction", out string? direction) || r.Direction == direction)
            .Where(r => !options.TryGetValue("--match", out string? text) || text.Split(',').Any(t => r.Id.Contains(t, StringComparison.Ordinal)));
        if (options.ContainsKey("--list"))
        {
            foreach (Row row in rows)
            {
                Console.WriteLine(row.Id);
            }

            return 0;
        }

        var labs = new Dictionary<string, Lab>(StringComparer.Ordinal);
        Dictionary<string, string> done = Read(results);
        var versions = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Row row in rows)
        {
            if (done.TryGetValue(row.Id, out string? earlier) && (earlier != "fail" || !options.ContainsKey("--retry-failed")))
            {
                continue;
            }

            if (!versions.TryGetValue(row.Peer.Name, out string? version))
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                versions[row.Peer.Name] = version = await row.Peer.VersionAsync(limit.Token).ConfigureAwait(false);
            }

            if (!labs.TryGetValue(row.Peer.PrimaryKey, out Lab? lab))
            {
                labs[row.Peer.PrimaryKey] = lab = new Lab(work, row.Peer.PrimaryKey);
            }

            done[row.Id] = await OneAsync(row, lab, Path.Combine(work, "r", row.Directory), version, results).ConfigureAwait(false);
        }

        return Summarise(Read(results));
    }

    private static async Task<string> OneAsync(Row row, Lab lab, string directory, string version, string results)
    {
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }

        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var scenario = new Scenario(row, lab, directory, timeout.Token);
        var watch = Stopwatch.StartNew();
        string result = "pass", reason = "";
        try
        {
            // A step that ignores cancellation still ends the row.
            await scenario.RunAsync().WaitAsync(TimeSpan.FromSeconds(75)).ConfigureAwait(false);
        }
        catch (NotApplicableException e)
        {
            (result, reason) = ("na", e.Message);
        }
#pragma warning disable CA1031 // Whatever ends a row is its result.
        catch (Exception e)
#pragma warning restore CA1031
        {
            (result, reason) = ("fail", $"{e.GetType().Name}: {e.Message}");
        }

        try
        {
            await scenario.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            reason += " (cleaning up timed out)";
        }

        IReadOnlyList<(string Name, string Value)> negotiated = scenario.Handshake?.Negotiated() ?? [];
        if (row.Kind is not ("feature" or "auth" or "device") && result != "na")
        {
            (result, reason) = Judge(row, scenario, negotiated, result, reason);
        }

        using var line = new MemoryStream();
        using (var json = new Utf8JsonWriter(line))
        {
            json.WriteStartObject();
            json.WriteString("id", row.Id);
            json.WriteString("peer", row.Peer.Name);
            json.WriteString("version", version);
            json.WriteString("identification", row.Direction == "client"
                ? scenario.Handshake?.Server.Identification
                : scenario.Handshake?.Client.Identification);
            json.WriteString("direction", row.Direction);
            foreach ((string name, string value) in negotiated)
            {
                json.WriteString(name, value);
            }

            json.WriteString("result", result);
            json.WriteString("reason", reason);
            if (result == "fail")
            {
                json.WriteString("peer_log", Output.Tail(scenario.PeerLog));
                File.WriteAllText(Path.Combine(directory, "peer.log"), scenario.PeerLog);
            }

            json.WriteNumber("ms", watch.ElapsedMilliseconds);
            json.WriteEndObject();
        }

        await File.AppendAllTextAsync(results, Encoding.UTF8.GetString(line.ToArray()) + "\n").ConfigureAwait(false);
        Console.WriteLine($"{result,-4} {row.Id} {watch.ElapsedMilliseconds} ms {(reason.Length > 160 ? reason[..160] : reason)}");

        // A failed row keeps its files.
        if (result != "fail")
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch (IOException)
            {
                // A process of the row still writes there.
            }
        }

        return result;
    }

    // An algorithm row passes only when that name was negotiated, and is not applicable only when the peer did not offer it.
    private static (string, string) Judge(
        Row row, Scenario scenario, IReadOnlyList<(string Name, string Value)> negotiated, string result, string reason)
    {
        string field = row.Kind switch { "cipher" => "cipher_cs", "mac" => "mac_cs", _ => row.Kind };
        string chosen = negotiated.FirstOrDefault(n => n.Name == field).Value ?? "-";
        if (result == "pass")
        {
            return chosen == row.Name ? (result, reason) : ("fail", $"negotiated {chosen}");
        }

        if (scenario.PeerLog.Contains("Cannot confirm a weak crypto primitive in batch mode", StringComparison.Ordinal))
        {
            return ("na", "the driver runs plink in batch mode, which refuses this one and has no option to accept it");
        }

        int list = row.Kind switch { "kex" => 0, "hostkey" => 1, "cipher" => 2, "mac" => 4, _ => 6 };
        Greeting? peer = row.Direction == "client" ? scenario.Handshake?.Server : scenario.Handshake?.Client;
        if (peer?.Offer is { } offer && offer.Count > list)
        {
            return offer[list].Contains(row.Name) ? (result, reason) : ("na", $"the peer does not offer {row.Name}: {string.Join(',', offer[list])}");
        }

        // It never sent its offer: only its own words that it does not know the name excuse that.
        string said = scenario.PeerLog;
        bool unknown = Unsupported.Any(words => said.Contains(words, StringComparison.Ordinal)) && said.Contains(row.Name, StringComparison.Ordinal);
        return unknown ? ("na", $"the peer does not know {row.Name}: {Output.Tail(said)}") : (result, reason);
    }

    private static Dictionary<string, string> Read(string results)
    {
        var done = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string line in File.Exists(results) ? File.ReadLines(results) : [])
        {
            try
            {
                using var json = JsonDocument.Parse(line);
                done[json.RootElement.GetProperty("id").GetString()!] = json.RootElement.GetProperty("result").GetString()!;
            }
            catch (JsonException)
            {
                // A line cut off by an interruption; its row runs again.
            }
        }

        return done;
    }

    private static int Summarise(Dictionary<string, string> done)
    {
        foreach (var group in done.GroupBy(r => string.Join('/', r.Key.Split('/')[..2])).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            Console.WriteLine($"{group.Key}: {group.Count(r => r.Value == "pass")} pass, {group.Count(r => r.Value == "fail")} fail, "
                + $"{group.Count(r => r.Value == "na")} not applicable");
        }

        return done.ContainsValue("fail") ? 1 : 0;
    }
}
