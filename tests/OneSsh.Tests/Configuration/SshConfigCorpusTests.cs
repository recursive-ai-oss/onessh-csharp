using System.Net;
using System.Runtime.CompilerServices;
using System.Threading;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client.Configuration;

namespace RecursiveAI.OneSsh.Tests.Configuration;

/// <summary>A scratch home and system directory, and a request that reads them.</summary>
internal sealed class ConfigHome : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("onessh-config");

    public ConfigHome()
    {
        Directory.CreateDirectory(Path.Combine(Home, ".ssh"));
        Directory.CreateDirectory(Etc);
    }

    public string Root => _root.FullName;

    public string Home => Path.Combine(Root, "home");

    public string Etc => Path.Combine(Root, "etc");

    public string UserConfig => Path.Combine(Home, ".ssh", "config");

    public string SystemConfig => Path.Combine(Etc, "ssh_config");

    public string Write(string path, string text)
    {
        path = Path.GetFullPath(path, Path.Combine(Home, ".ssh"));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return path;
    }

    public static void SetMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }
    }

    public SshConfigRequest Request(string host = "h1") => new()
    {
        Host = host,
        Files = [new SshConfigFile(UserConfig), new SshConfigFile(SystemConfig, SshConfigScope.System)],
        LocalUserName = "tester",
        LocalUserId = "1000",
        LocalHostName = "box.example.test",
        HomeDirectory = Home,
        SystemConfigDirectory = Etc,
    };

    /// <summary>Resolves <paramref name="config"/> as the user's file.</summary>
    public Task<SshHostConfiguration> ResolveAsync(string config, Func<SshConfigRequest, SshConfigRequest>? change = null, string host = "h1")
    {
        Write(UserConfig, config);
        SshConfigRequest request = Request(host);
        return SshConfig.ResolveAsync(change?.Invoke(request) ?? request);
    }

    public void Dispose() => _root.Delete(recursive: true);
}

/// <summary>Resolution agrees with what <c>ssh -G</c> reported for the same files; the files under <c>testdata/ssh-config</c>
/// are written by <c>tools/make-ssh-config-corpus.py</c>.</summary>
public class SshConfigCorpusTests
{
    public static TheoryData<string> Cases => [.. Directory.EnumerateFiles(Corpus(), "*.txt").Select(f => Path.GetFileNameWithoutExtension(f)!).Order()];

    private static string Corpus([CallerFilePath] string source = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(source)!, "../../../testdata/ssh-config"));

    private sealed record Case(string Args, List<(string Path, string Text)> Files, List<(string Keyword, string Value)> Lines, string Hosts);

    // What the resolver of the sandbox did with its /etc/hosts: names without regard to case, and the line's first name for all.
    private static ValueTask<string?> Lookup(string hosts, string name) => new(hosts.Split('\n')
        .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).ToArray())
        .FirstOrDefault(names => names.Contains(name, StringComparer.OrdinalIgnoreCase))?[0]);

    private static Case Load(string name)
    {
        var files = new List<(string, string)>();
        var lines = new List<(string, string)>();
        string args = string.Empty;
        string section = string.Empty;
        string hosts = string.Empty;
        foreach (string line in File.ReadAllText(Path.Combine(Corpus(), name + ".txt")).Split('\n'))
        {
            if (line.StartsWith("=== ", StringComparison.Ordinal))
            {
                section = line[4..];
                if (section.StartsWith("file ", StringComparison.Ordinal))
                {
                    files.Add((section[5..], string.Empty));
                }
            }
            else if (section == "hosts")
            {
                hosts += line + "\n";
            }
            else if (section == "args" && line.Length > 0)
            {
                args = line;
            }
            else if (section.StartsWith("file ", StringComparison.Ordinal))
            {
                (string path, string text) = files[^1];
                files[^1] = (path, text + line + "\n");
            }
            else if (section == "ssh -G" && line.Length > 0)
            {
                int space = line.IndexOf(' ', StringComparison.Ordinal);
                lines.Add(space < 0 ? (line, string.Empty) : (line[..space], line[(space + 1)..]));
            }
        }

        return new Case(args, files, lines, hosts);
    }

    private static SshConfigRequest Arguments(SshConfigRequest request, string args)
    {
        string[] words = args.Split(' ');
        bool subsystem = false;
        int i = 0;
        for (; i < words.Length && words[i].StartsWith('-'); i++)
        {
            request = words[i] switch
            {
                "-p" => request with { Port = int.Parse(words[++i], System.Globalization.CultureInfo.InvariantCulture) },
                "-P" => request with { Tag = words[++i] },
                _ => request,
            };
            subsystem |= words[i] == "-s";
        }

        string[] destination = words[i].Split('@');
        string command = string.Join(' ', words[(i + 1)..]);
        return request with
        {
            Host = destination[^1],
            UserName = destination.Length > 1 ? destination[0] : null,
            Command = command.Length > 0 ? command : null,
            SessionType = subsystem ? SshConfigSessionType.Subsystem : null,
        };
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task AgreesWithSsh(string name)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The corpus is written on Unix.");
        Case test = Load(name);
        Case defaults = Load("defaults");
        using var home = new ConfigHome();
        string alice = Path.Combine(home.Root, "alice");
        string Local(string text) => text.Replace("/fixture/home", home.Home, StringComparison.Ordinal)
            .Replace("/fixture/alice", alice, StringComparison.Ordinal).Replace("/etc/ssh", home.Etc, StringComparison.Ordinal);
        foreach ((string path, string text) in test.Files)
        {
            home.Write(path.StartsWith("etc:", StringComparison.Ordinal) ? Path.Combine(home.Etc, path[4..]) : Path.Combine(home.Home, path), text);
        }

        SshConfigRequest request = Arguments(home.Request() with
        {
            Version = "OpenSSH_10.6p2",
            Environment = v => v switch { "HOME" => home.Home, "FOO" => "bar", _ => null },
            UserHomeDirectory = u => u == "alice" ? alice : null,
            LocalAddresses = [IPAddress.Loopback, IPAddress.IPv6Loopback],
            RunMatchCommand = SshConfig.RunShellCommandAsync,
            LookupHostName = (name, _) => Lookup(test.Hosts, name),
        }, test.Args);
        SshHostConfiguration config = await SshConfig.ResolveAsync(request, TestContext.Current.CancellationToken);

        List<string> keywords = [.. defaults.Lines.Concat(test.Lines).Select(l => l.Keyword.TrimStart('-')).Append("proxyjump")
            .Concat(config.Settings.Select(s => s.Keyword)).Distinct()];
        string written = string.Join('\n', test.Files.Select(f => f.Text));
        var differences = new List<string>();
        foreach (string keyword in keywords)
        {
            if (!Reported(keyword)
                || (keyword == "sessiontype" && request.SessionType is not null) || (keyword == "tag" && request.Tag is not null))
            {
                continue;
            }

            List<string> expected = [.. (test.Lines.Any(l => l.Keyword.TrimStart('-') == keyword) ? test : defaults).Lines
                .Where(l => l.Keyword == keyword).Select(l => Local(Comparable(keyword, l.Value, written)))];
            List<string> actual = Actual(config, keyword, home.Home, written);
            // ssh also lists a forwarding to or from a socket among the dynamic ones.
            if (keyword == "dynamicforward" && config.LocalForwards.Concat(config.RemoteForwards).Any(f => (f.ListenPath ?? f.TargetPath) is not null))
            {
                continue;
            }

            if (!expected.SequenceEqual(actual))
            {
                differences.Add($"{keyword}: ssh [{string.Join(" | ", expected)}] library [{string.Join(" | ", actual)}]");
            }
        }

        Assert.True(differences.Count == 0, string.Join('\n', differences));
    }

    private static bool Reported(string keyword) => keyword is not ("controlpath" or "controlpersist"
        or "controlmaster" or "ignoreunknown" or "protocol" or "cipher" or "useroaming" or "include" or "gssapiauthentication" or "gssapidelegatecredentials");

    // The library's default sets leave out SHA-1 MACs and the post-quantum signature, which ssh has.
    private static string Comparable(string keyword, string value, string written) => keyword switch
    {
        "macs" or "hostkeyalgorithms" or "pubkeyacceptedalgorithms" or "casignaturealgorithms" or "hostbasedacceptedalgorithms" =>
            string.Join(',', value.Split(',').Where(n => !n.StartsWith("ssh-mldsa", StringComparison.Ordinal)
                && (!n.StartsWith("hmac-sha1", StringComparison.Ordinal) || written.Contains("sha1", StringComparison.Ordinal)))),
        "canonicalizehostname" or "pubkeyauthentication" or "stricthostkeychecking" or "tcpkeepalive" or "updatehostkeys" or "requesttty" =>
            value switch { "true" => "yes", "false" => "no", _ => value },
        _ => value,
    };

    private static List<string> Actual(SshHostConfiguration config, string keyword, string home, string written)
    {
        IEnumerable<SshConfigSetting> settings = config.Settings.Where(s => s.Keyword == keyword);
        List<string> Raw() => [.. settings.SelectMany(s => s.Written)];
        List<string> Joined(IEnumerable<string> values) => values.Any() ? [string.Join(' ', values)] : [];
        List<string> List(IEnumerable<string> names) =>
            [Comparable(keyword, string.Join(',', names.Where(n => SupportedBySsh(n))), written)];
        return keyword switch
        {
            "host" => [config.OriginalHost],
            "localcommand" or "knownhostscommand" => [.. Raw().Where(v => v != "none")],
            "canonicaldomains" or "canonicalizepermittedcnames" or "channeltimeout" => Joined(config.GetValues(keyword)),
            "hostname" => [config.HostName.Value],
            "port" => [config.Port.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)],
            "user" => [config.UserName.Value],
            "ciphers" => List(config.Algorithms.Ciphers),
            "macs" => List(config.Algorithms.Macs),
            "kexalgorithms" => List(config.Algorithms.KeyExchange),
            "hostkeyalgorithms" => List(config.Algorithms.HostKey),
            "pubkeyacceptedalgorithms" => List(config.Algorithms.PublicKey),
            "casignaturealgorithms" => List(config.Algorithms.CertificateAuthority),
            "hostbasedacceptedalgorithms" => settings.Any()
                ? List(ConfigAlgorithmsResult(config)) : List(SshAlgorithms.Default(SshRole.Client).PublicKey),
            "identityfile" => settings.Any() ? Raw() : [.. config.IdentityFiles.Select(f => f.Value.Replace(home, "~", StringComparison.Ordinal))],
            "certificatefile" => Raw(),
            "userknownhostsfile" => settings.Any()
                ? Joined(settings.SelectMany(s => s.Values)) : Joined(config.UserKnownHostsFiles.Select(f => f.Value)),
            "globalknownhostsfile" => settings.Any() ? Joined(Raw()) : Joined(config.GlobalKnownHostsFiles.Select(f => f.Value)),
            "compression" => [config.Algorithms.Compression.Length > 1 ? "yes" : "no"],
            "connecttimeout" => [config.ConnectTimeout is { } t ? ((long)t.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture) : "none"],
            "rekeylimit" => [settings.Any() ? string.Join(' ', settings.First().Values) : "0 0"],
            "proxyjump" => config.ProxyJump.Length == 0 ? [] : [string.Join(',', config.ProxyJump.Select(Jump))],
            "proxycommand" => config.ProxyCommand is null ? [] : Raw(),
            "localforward" => [.. config.LocalForwards.Select(Forward)],
            "remoteforward" => [.. config.RemoteForwards.Select(Forward)],
            "dynamicforward" => [.. config.DynamicForwards.Select(Forward)],
            "sendenv" or "setenv" => [.. settings.SelectMany(s => s.Values)],
            "permitremoteopen" => Joined(config.GetValues(keyword)),
            // ssh reports the unset provider as the variable it would read.
            "securitykeyprovider" => config.GetValue(keyword) is { } provider ? [provider] : ["$SSH_SK_PROVIDER"],
            _ => [.. config.GetValues(keyword)],
        };
    }

    private static IEnumerable<string> ConfigAlgorithmsResult(SshHostConfiguration config)
    {
        // Host-based authentication has no set of its own; apply the line to the public key set as the library does.
        string value = config.GetValue("hostbasedacceptedalgorithms")!;
        Assert.StartsWith("-", value, StringComparison.Ordinal);
        string[] removed = value[1..].Split(',');
        return SshAlgorithms.Default(SshRole.Client).PublicKey.Where(n => !removed.Any(r => System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(r, n)));
    }

    private static bool SupportedBySsh(string name) => name != "ssh-dss";

    private static string Jump(SshConfigJump jump) =>
        (jump.User is null ? string.Empty : jump.User + "@")
        + (jump.Host.Contains(':', StringComparison.Ordinal) ? $"[{jump.Host}]" : jump.Host)
        + (jump.Port is null ? string.Empty : $":{jump.Port}");

    private static string Forward(SshConfigForward f)
    {
        string listen = f.ListenPath ?? (f.ListenAddress is null ? $"{f.ListenPort}" : $"[{f.ListenAddress}]:{f.ListenPort}");
        if (f.Origin is null || (f.IsDynamic && f.ListenPath is null && !IsRemote(f)))
        {
            return listen;
        }

        return $"{listen} {f.TargetPath ?? (f.TargetHost is null ? "[socks]:0" : $"[{f.TargetHost}]:{f.TargetPort}")}";

        bool IsRemote(SshConfigForward forward) => File.ReadLines(forward.Origin.File!).ElementAt(forward.Origin.Line - 1)
            .TrimStart().StartsWith("RemoteForward", StringComparison.OrdinalIgnoreCase);
    }
}
