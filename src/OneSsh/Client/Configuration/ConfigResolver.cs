using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Net;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Reads the files of one request. The first value obtained for a keyword wins; a few keywords add up. A
/// <c>Match final</c> makes a second pass over the files, in which <c>Host</c> matches the resolved host name (observed against
/// OpenSSH 10.6).</summary>
internal sealed class ConfigResolver
{
    private const int MaxIncludeDepth = 16;
    private const int MaxFiles = 1024;
    private const int MaxCharacters = 16 * 1024 * 1024;

    private readonly SshConfigRequest _request;
    private readonly CancellationToken _cancellationToken;
    private readonly Dictionary<string, string?> _texts = new(StringComparer.Ordinal);
    private readonly bool _inMemory;
    private List<SshConfigSetting> _settings = [];
    private bool _finalRequested;
    private bool _finalPass;
    private int _files;
    private long _characters;

    /// <param name="request">What to resolve.</param>
    /// <param name="cancellationToken">Stops the reading and any command.</param>
    /// <param name="files">For tests and fuzzing: the only files there are, by full path. The file system is then left
    /// alone.</param>
    public ConfigResolver(SshConfigRequest request, CancellationToken cancellationToken, IReadOnlyDictionary<string, string>? files = null)
    {
        _inMemory = files is not null;
        foreach ((string path, string text) in files ?? new Dictionary<string, string>())
        {
            _texts.Add(Path.GetFullPath(path), text);
        }

        _request = request;
        _cancellationToken = cancellationToken;
    }

    /// <summary>One file being read. <see cref="Never"/> is set for a file included from a block that does not apply: nothing in
    /// it applies either.</summary>
    private sealed record Frame(SshConfigScope Scope, bool Never, int Depth);

    // A line without a file is one of the request's options.
    private sealed record Line(string? File, int Number, string Keyword)
    {
        public SshConfigOrigin Origin => File is null ? SshConfigOrigin.Request : new(SshConfigOriginKind.File, File, Number);

        public SshConfigurationException Error(string problem, Exception? inner = null) => new(problem, File, Number, Keyword, inner);
    }

    public async Task<SshHostConfiguration> ResolveAsync()
    {
        ConfigTokens.CheckDestination(_request);
        ApplyOptions();
        await ReadAllAsync().ConfigureAwait(false);
        string canonicalize = Find("canonicalizehostname")?.Values[0] ?? "no";
        if (_finalRequested || canonicalize != "no")
        {
            // ssh fixes the host name before it reads the files again.
            if (Find("hostname") is null)
            {
                _settings.Add(new SshConfigSetting("hostname", [ConfigTokens.NormalizeHost(_request.Host)], [_request.Host], SshConfigOrigin.Request));
            }

            // "yes" leaves a name reached through a proxy to the proxy; the files are read again all the same (observed).
            if (canonicalize == "always" || (canonicalize == "yes" && !Proxied()))
            {
                await CanonicalizeAsync().ConfigureAwait(false);
            }

            _finalPass = true;
            await ReadAllAsync().ConfigureAwait(false);
        }

        return Finish();
    }

    // ssh reads -o before any file, and once: the files may be read twice, the options are not.
    private void ApplyOptions()
    {
        foreach (string option in _request.Options.IsDefault ? [] : _request.Options)
        {
            if (option.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0 || ConfigLine.Split(option) is not var (word, rest))
            {
                throw new SshConfigurationException($"The option \"{option}\" is not one configuration line.");
            }

            var line = new Line(null, 0, ConfigKeywords.Canonical(word));
            if (line.Keyword is "host" or "match" or "include" || !ConfigKeywords.All.ContainsKey(line.Keyword))
            {
                throw line.Error($"\"{word}\" is not a keyword that can be given as an option.");
            }

            try
            {
                Obtain(line, ConfigKeywords.TakesRestOfLine(line.Keyword)
                    ? rest.Length > 0 ? [rest] : throw new FormatException("an argument is missing")
                    : ConfigLine.Arguments(rest), active: true);
            }
            catch (FormatException ex)
            {
                throw line.Error($"Option \"{option}\": {ex.Message}", ex);
            }
        }
    }

    private async Task ReadAllAsync()
    {
        foreach (SshConfigFile file in _request.Files)
        {
            string path = Path.GetFullPath(file.Path);
            if (!await ReadFileAsync(path, file.CheckPermissions, new Frame(file.Scope, Never: false, Depth: 0), active: true).ConfigureAwait(false)
                && file.Required)
            {
                throw new SshConfigurationException("there is no such file", file.Path);
            }
        }
    }

    private async Task<bool> ReadFileAsync(string path, bool checkPermissions, Frame frame, bool active)
    {
        // A file met again is taken from the first reading, but one that must now be checked is read again.
        if (!_texts.TryGetValue(path, out string? text) || (checkPermissions && !_inMemory && text is not null))
        {
            text = _inMemory ? null : await ConfigFileReader.ReadAsync(path, checkPermissions, _cancellationToken).ConfigureAwait(false);
            _texts[path] = text;
        }

        if (text is null)
        {
            return false;
        }

        if (text.Contains('\0', StringComparison.Ordinal))
        {
            throw new SshConfigurationException("the file has a NUL byte", path);
        }

        if (++_files > MaxFiles || (_characters += text.Length) > MaxCharacters)
        {
            throw new SshConfigurationException("the files include too much", path);
        }

        int number = 0;
        foreach (string raw in text.Split('\n'))
        {
            _cancellationToken.ThrowIfCancellationRequested();
            number++;
            // ssh reads a line as a C string; a path or name cut at a NUL is not the one that was checked.
            if (ConfigLine.Split(raw) is var (cut, value) && (cut.Contains('\0', StringComparison.Ordinal) || value.Contains('\0', StringComparison.Ordinal)))
            {
                throw new SshConfigurationException("A line has a NUL character in it.");
            }

            if (ConfigLine.Split(raw) is not var (word, rest))
            {
                continue;
            }

            var line = new Line(path, number, ConfigKeywords.Canonical(word));
            if (!ConfigKeywords.All.ContainsKey(line.Keyword))
            {
                if (Find("ignoreunknown") is { } ignore && ConfigPatterns.MatchList(line.Keyword, ignore.Values[0].ToLowerInvariant()))
                {
                    continue;
                }

                throw line.Error($"\"{line.Keyword}\" is not a keyword; IgnoreUnknown can name it");
            }

            try
            {
                IReadOnlyList<string> args = ConfigKeywords.TakesRestOfLine(line.Keyword)
                    ? rest.Length > 0 ? [rest] : throw new FormatException("an argument is missing")
                    : ConfigLine.Arguments(rest);
                switch (line.Keyword)
                {
                    case "host":
                        active = HostMatches(args) && !frame.Never;
                        break;
                    case "match":
                        active = await MatchesAsync(args, line, frame.Never).ConfigureAwait(false) && !frame.Never;
                        break;
                    case "include":
                        await IncludeAsync(args, line, frame, active).ConfigureAwait(false);
                        break;
                    default:
                        Obtain(line, args, active);
                        break;
                }
            }
            catch (FormatException ex)
            {
                throw line.Error(ex.Message, ex);
            }
        }

        return true;
    }

    private bool Proxied() => Find("proxycommand") is { } command && !IsNone(command.Values[0])
        || Find("proxyjump") is { } jump && !IsNone(jump.Values[0]);

    // ssh_config(5) CanonicalizeHostname and the keywords with it; the order of the steps is as OpenSSH 10.6 was observed to
    // take them.
    private async Task CanonicalizeAsync()
    {
        SshConfigSetting by = Find("canonicalizehostname")!;
        string name = CurrentHost;
        if (name.AsSpan().IndexOfAny(':', '%') >= 0 || IPAddress.TryParse(name, out _))
        {
            return;
        }

        (string Sources, string Targets)[] rules = [.. (Find("canonicalizepermittedcnames")?.Values ?? [])
            .Where(static r => r != "none")
            .Select(static r => (r[..r.IndexOf(':', StringComparison.Ordinal)], r[(r.IndexOf(':', StringComparison.Ordinal) + 1)..]))];
        int maxDots = Find("canonicalizemaxdots") is { } dots ? int.Parse(dots.Values[0], CultureInfo.InvariantCulture) : 1;

        Task<string?> Lookup(string asked) => _request.LookupHostName is { } lookup
            ? lookup(asked, _cancellationToken).AsTask()
            : throw Error(by, "CanonicalizeHostname needs names to be looked up, and the request allows none");

        string Follow(string source, string found)
        {
            string target = found.TrimEnd('.');
            if (target.Equals(source, StringComparison.OrdinalIgnoreCase)
                || !rules.Any(r => ConfigPatterns.MatchList(source, r.Sources) && ConfigPatterns.MatchList(target, r.Targets)))
            {
                return source;
            }

            // The name comes from the network and goes into files, patterns and commands.
            return target.Length > 0 && target[0] != '-' && target.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')
                ? target
                : throw Error(by, $"the name that {source} stands for has characters that may not be used");
        }

        void Become(string canonical)
        {
            string host = ConfigTokens.NormalizeHost(canonical);
            _settings.RemoveAll(static s => s.Keyword == "hostname");
            _settings.Add(new SshConfigSetting("hostname", [host], [host], by.Origin));
        }

        async Task FollowOwnAsync(string own) => Become(Follow(own,
            await Lookup(own).ConfigureAwait(false) ?? throw Error(by, $"Could not resolve host \"{own}\"")));

        if (name.EndsWith('.'))
        {
            if (await Lookup(name).ConfigureAwait(false) is { } found)
            {
                Become(Follow(name.TrimEnd('.'), found));
                return;
            }
        }
        else if (name.Count(static c => c == '.') > maxDots)
        {
            if (rules.Length > 0)
            {
                await FollowOwnAsync(name).ConfigureAwait(false);
            }

            return;
        }
        else
        {
            foreach (string domain in (Find("canonicaldomains")?.Values ?? []).Where(static d => d != "none"))
            {
                string full = $"{name}.{domain.TrimEnd('.')}";
                if (await Lookup(full + ".").ConfigureAwait(false) is { } found)
                {
                    Become(Follow(full.ToLowerInvariant(), found));
                    return;
                }
            }
        }

        if (Find("canonicalizefallbacklocal")?.Values[0] == "no")
        {
            throw Error(by, $"Could not resolve host \"{name}\"");
        }

        if (rules.Length > 0)
        {
            await FollowOwnAsync(name).ConfigureAwait(false);
        }
    }

    private bool HostMatches(IReadOnlyList<string> patterns)
    {
        if (patterns.Count == 0 || patterns.Any(static p => p.Length == 0))
        {
            throw new FormatException("a pattern is missing");
        }

        return ConfigPatterns.MatchList(_finalPass ? CurrentHost : _request.Host, patterns);
    }

    private async Task<bool> MatchesAsync(IReadOnlyList<string> args, Line line, bool never)
    {
        if (args.Count == 0)
        {
            throw new FormatException("a condition is missing");
        }

        bool result = true;
        for (int i = 0; i < args.Count; i++)
        {
            string token = args[i];
            bool negated = token.StartsWith('!');
            token = token[(negated ? 1 : 0)..];
            int equals = token.IndexOf('=', StringComparison.Ordinal);
            string criterion = (equals < 0 ? token : token[..equals]).ToLowerInvariant();
            string? value = equals < 0 ? null : token[(equals + 1)..];
            bool holds;
            if (criterion is "all" or "canonical" or "final")
            {
                if (value is not null || (criterion == "all" && i != args.Count - 1))
                {
                    throw new FormatException($"\"{criterion}\" takes no argument, and \"all\" comes last");
                }

                _finalRequested |= criterion == "final" && !negated;
                holds = criterion == "all" || _finalPass;
            }
            else
            {
                value ??= ++i < args.Count ? args[i] : null;
                if (value is null || (value.Length == 0 && criterion is not ("tagged" or "command")))
                {
                    throw new FormatException($"\"{criterion}\" needs an argument");
                }

                switch (criterion)
                {
                    case "host":
                        holds = ConfigPatterns.MatchList(CurrentHost.ToLowerInvariant(), value.ToLowerInvariant());
                        break;
                    case "originalhost":
                        holds = ConfigPatterns.MatchList(_request.Host.ToLowerInvariant(), value.ToLowerInvariant());
                        break;
                    case "user":
                        holds = ConfigPatterns.MatchList(CurrentUser, value);
                        break;
                    case "localuser":
                        holds = ConfigPatterns.MatchList(_request.LocalUserName, value);
                        break;
                    case "tagged":
                        holds = ConfigPatterns.MatchList(_request.Tag ?? Find("tag")?.Values[0] ?? string.Empty, value);
                        break;
                    case "command":
                        holds = ConfigPatterns.MatchList(_request.Command ?? string.Empty, value);
                        break;
                    case "sessiontype":
                        holds = ConfigPatterns.MatchList(CurrentSessionType, value);
                        break;
                    case "version":
                        holds = ConfigPatterns.MatchList(_request.Version, value);
                        break;
                    case "localnetwork":
                        var networks = ConfigPatterns.Networks(value);
                        // Not knowing the addresses must not quietly skip a block.
                        holds = result && !never && (_request.LocalAddresses
                            ?? throw new FormatException("Match localnetwork needs the local addresses, which were not given"))
                            .Any(a => networks.Any(n => n.Contains(a)));
                        break;
                    case "exec":
                        // Nothing runs when the answer could not matter.
                        holds = result && !never && await RunAsync(value, line).ConfigureAwait(false);
                        break;
                    default:
                        throw new FormatException($"\"{criterion}\" is not a Match condition");
                }
            }

            result = result && holds != negated;
        }

        return result;
    }

    private async Task<bool> RunAsync(string value, Line line)
    {
        ConfigTokens tokens = Tokens(CurrentHost, CurrentUser, JumpHost(CurrentHost, CurrentUser));
        string command = tokens.Expand(value, ConfigTokens.Standard, environment: false, tilde: false, ConfigUse.Command);
        Func<SshConfigCommand, CancellationToken, ValueTask<bool>> run = _request.RunMatchCommand
            ?? throw new FormatException("Match exec needs a command to be run, and the request allows none");
        return await run(new SshConfigCommand(command, line.File!, line.Number), _cancellationToken).ConfigureAwait(false);
    }

    private async Task IncludeAsync(IReadOnlyList<string> args, Line line, Frame frame, bool active)
    {
        if (args.Count == 0)
        {
            throw new FormatException("a file is missing");
        }

        if (frame.Depth == MaxIncludeDepth)
        {
            throw new FormatException("files are included too deeply");
        }

        foreach (string arg in args)
        {
            if (arg.StartsWith('~') && frame.Scope == SshConfigScope.System)
            {
                throw new FormatException("the system's files cannot include from a home directory");
            }

            ConfigTokens tokens = Tokens(CurrentHost, CurrentUser, JumpHost(CurrentHost, CurrentUser));
            string pattern = tokens.Expand(arg, ConfigTokens.Standard, environment: true, tilde: true, ConfigUse.Pattern);
            if (!Path.IsPathRooted(pattern))
            {
                pattern = (frame.Scope == SshConfigScope.User ? _request.HomeDirectory.TrimEnd('/') + "/.ssh" : _request.SystemConfigDirectory)
                    + "/" + pattern;
            }

            foreach (string path in _inMemory ? [Path.GetFullPath(pattern)] : Expand(Path.GetFullPath(pattern)))
            {
                await ReadFileAsync(path, checkPermissions: true, new Frame(frame.Scope, !active, frame.Depth + 1), active).ConfigureAwait(false);
            }
        }
    }

    // glob(7), segment by segment, in lexical order. A pattern that matches nothing includes nothing.
    private static List<string> Expand(string pattern)
    {
        string root = Path.GetPathRoot(pattern)!;
        List<string> paths = [root];
        foreach (string segment in pattern[root.Length..].Split(['/', Path.DirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment.AsSpan().IndexOfAny('*', '?', '[') < 0)
            {
                paths = [.. paths.Select(p => Path.Combine(p, segment))];
                continue;
            }

            var next = new List<string>();
            foreach (string directory in paths.Where(Directory.Exists))
            {
                try
                {
                    next.AddRange(Directory.EnumerateFileSystemEntries(directory)
                        .Where(e => ConfigPatterns.Glob(Path.GetFileName(e), segment))
                        .Order(StringComparer.Ordinal));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // As glob does, pass over a directory that cannot be listed.
                }

                if (next.Count > MaxFiles)
                {
                    throw new FormatException("the pattern matches too many files");
                }
            }

            paths = next;
        }

        return paths;
    }

    private SshConfigSetting? Find(string keyword) => _settings.Find(s => s.Keyword == keyword);

    private string CurrentHost => Find("hostname")?.Values[0] ?? _request.Host;

    // Later lines see a configured user with its variables expanded and its tokens not (observed).
    private string CurrentUser => _request.UserName
        ?? (Find("user") is { } user
            ? Tokens(string.Empty, string.Empty, string.Empty).Expand(user.Values[0], string.Empty, environment: true, tilde: false)
            : _request.LocalUserName);

    private int CurrentPort => _request.Port
        ?? (Find("port") is { } port ? int.Parse(port.Values[0], CultureInfo.InvariantCulture) : 22);

    private string CurrentSessionType
    {
        get
        {
            string? configured = Find("sessiontype")?.Values[0];
            return _request.SessionType switch
            {
                SshConfigSessionType.Shell => "shell",
                SshConfigSessionType.Exec => "exec",
                SshConfigSessionType.Subsystem => "subsystem",
                SshConfigSessionType.None => "none",
                _ => configured is "none" or "subsystem" ? configured : string.IsNullOrEmpty(_request.Command) ? "shell" : "exec",
            };
        }
    }

    private ConfigTokens Tokens(string host, string user, string jumpHost) =>
        new(_request, host, CurrentPort, user, Find("hostkeyalias")?.Values[0] ?? _request.Host, jumpHost);

    // The hops of the ProxyJump in force, with its tokens expanded.
    private ImmutableArray<SshConfigJump> Jumps(string host, string user)
    {
        if (Find("proxyjump") is not { } setting)
        {
            return [];
        }

        // Guarded here because the last hop (%j) is also asked for while other values are expanded.
        return Guard(setting, () => ConfigValues.Jumps(
            Tokens(host, user, string.Empty).Expand(setting.Written[0], ConfigTokens.Proxy, environment: false, tilde: false, ConfigUse.Command)));
    }

    // %j is the host of the last hop (observed).
    private string JumpHost(string host, string user) => Jumps(host, user) is [.., var last] ? last.Host : string.Empty;

    /// <summary>Checks a line, and keeps it if its block applies and it says something new.</summary>
    private void Obtain(Line line, IReadOnlyList<string> args, bool active)
    {
        string keyword = line.Keyword;
        ImmutableArray<string> values;
        switch (keyword)
        {
            case "localforward" or "remoteforward" or "dynamicforward":
                _ = ConfigValues.Forward(keyword, args, line.Origin);
                values = [.. args];
                break;
            case "sendenv":
                values = args.Count > 0 && !args.Any(static a => a.Length == 0 || a.Contains('=', StringComparison.Ordinal))
                    ? [.. args]
                    : throw new FormatException("a variable name is missing or has \"=\"");
                break;
            case "setenv":
                values = args.Count > 0 && args.All(static a => a.IndexOf('=', StringComparison.Ordinal) > 0)
                    ? [.. args.DistinctBy(static a => a[..a.IndexOf('=', StringComparison.Ordinal)])]
                    : throw new FormatException("each argument is NAME=value");
                break;
            case "proxyjump":
                _ = ConfigValues.Jumps(args[0]);
                values = [.. args];
                break;
            case "proxycommand" or "remotecommand" or "localcommand" or "ignoreunknown" or "tag" or "hostname" or "user" or "identityfile"
                or "certificatefile":
                values = [ConfigValues.One(args)];
                break;
            case "forwardagent":
                string agent = ConfigValues.One(args);
                values = [agent.ToLowerInvariant() is "yes" or "true" ? "yes" : agent.ToLowerInvariant() is "no" or "false" ? "no" : agent];
                break;
            case "hostkeyalias":
                values = [ConfigValues.Lower(args)];
                break;
            case var _ when ConfigAlgorithms.IsAlgorithmKeyword(keyword):
                values = [ConfigValues.One(args)];
                ConfigAlgorithms.Check(keyword, values[0]);
                break;
            default:
                values = ConfigKeywords.Normalize(keyword, args);
                break;
        }

        if (!active)
        {
            return;
        }

        if (keyword == "refuseconnection")
        {
            throw line.Error($"the configuration refuses this connection: {string.Join(' ', args)}");
        }

        if ((keyword == "user" && _request.UserName is not null) || (keyword == "port" && _request.Port is not null))
        {
            return;
        }

        ImmutableArray<string> written = [.. args];
        switch (keyword)
        {
            case "identityfile" or "certificatefile" or "localforward" or "remoteforward" or "dynamicforward":
                if (_settings.Exists(s => s.Keyword == keyword && s.Written.SequenceEqual(written)))
                {
                    return;
                }

                break;
            case "sendenv":
                // "-pattern" takes back names sent earlier.
                var names = new List<string>();
                foreach (string name in values)
                {
                    if (name.StartsWith('-'))
                    {
                        names.RemoveAll(n => ConfigPatterns.Match(n, name.AsSpan(1)));
                        _settings = [.. _settings.Select(s => s.Keyword != "sendenv" ? s : Without(s, name[1..])).Where(static s => s.Values.Length > 0)];
                    }
                    else
                    {
                        names.Add(name);
                    }
                }

                if (names.Count == 0)
                {
                    return;
                }

                values = written = [.. names];
                break;
            // Whichever of the two proxy keywords comes first stops the other, but "ProxyJump none" leaves a command possible.
            case "proxycommand":
                if (Find("proxycommand") is not null || (Find("proxyjump") is { } jump && !IsNone(jump.Values[0])))
                {
                    return;
                }

                break;
            case "proxyjump":
                if (Find("proxyjump") is not null || Find("proxycommand") is not null)
                {
                    return;
                }

                break;
            case "hostname":
                // Expanded at once, because later Match lines see it.
                var tokens = Tokens(_request.Host, CurrentUser, string.Empty);
                string expanded = tokens.Expand(values[0], "%h", environment: false, tilde: false);
                try
                {
                    values = [ConfigTokens.NormalizeHost(expanded)];
                }
                catch (ArgumentException ex)
                {
                    throw new FormatException(ex.Message, ex);
                }

                if (Find("hostname") is not null)
                {
                    return;
                }

                break;
            default:
                if (Find(keyword) is not null)
                {
                    return;
                }

                break;
        }

        _settings.Add(new SshConfigSetting(keyword, values, written, line.Origin));
    }

    private static SshConfigSetting Without(SshConfigSetting setting, string pattern)
    {
        ImmutableArray<string> names = [.. setting.Values.Where(n => !ConfigPatterns.Match(n, pattern))];
        return setting with { Values = names, Written = names };
    }

    private static bool IsNone(string value) => value.Equals("none", StringComparison.OrdinalIgnoreCase);

    /// <summary>Expands the values that waited for the whole configuration, and builds the result.</summary>
    private SshHostConfiguration Finish()
    {
        SshConfigValue<string> host = Find("hostname") is { } h
            ? new(h.Values[0], h.Origin)
            : new(ConfigTokens.NormalizeHost(_request.Host), SshConfigOrigin.Request);
        SshConfigValue<int> port = _request.Port is { } p ? new(p, SshConfigOrigin.Request)
            : Find("port") is { } ps ? new(CurrentPort, ps.Origin)
            : new(22, SshConfigOrigin.Default);

        SshConfigValue<string> user = _request.UserName is { } u ? new(u, SshConfigOrigin.Request) : new(_request.LocalUserName, SshConfigOrigin.Default);
        if (Find("user") is { } us)
        {
            string expanded = Expanded(us, us.Values[0], Tokens(host.Value, user.Value, JumpHost(host.Value, user.Value)), "%dhijkLlnpu", environment: true);
            Replace(us, us with { Values = [expanded] });
            user = new(expanded, us.Origin);
        }

        ImmutableArray<SshConfigJump> jumps = Jumps(host.Value, user.Value);
        ConfigTokens tokens = Tokens(host.Value, user.Value, jumps is [.., var last] ? last.Host : string.Empty);
        for (int i = 0; i < _settings.Count; i++)
        {
            SshConfigSetting s = _settings[i];
            _settings[i] = s.Keyword switch
            {
                "identityfile" or "certificatefile" or "identityagent" or "userknownhostsfile" or "forwardagent" or "revokedhostkeys" =>
                    s with { Values = [.. s.Values.Select(v => Expanded(s, v, tokens, ConfigTokens.Standard, environment: true, tilde: true, ConfigUse.Path))] },
                "globalknownhostsfile" => s with { Values = [.. s.Values.Select(v => Expanded(s, v, tokens, string.Empty, tilde: true))] },
                "remotecommand" => s with { Values = [Expanded(s, s.Values[0], tokens, ConfigTokens.Standard, use: ConfigUse.Command)] },
                "setenv" => s with { Values = [.. s.Values.Select(v => SetEnv(s, v, tokens))] },
                "localforward" or "remoteforward" => s with { Values = [.. s.Values.Select(v => Guard(s, () => SocketPath(v, tokens)))] },
                "localcommand" when Find("permitlocalcommand")?.Values[0] == "yes" && !IsNone(s.Values[0]) =>
                    s with { Values = [Expanded(s, s.Values[0], tokens, ConfigTokens.Local, use: ConfigUse.Command)] },
                "proxycommand" when !IsNone(s.Values[0]) =>
                    s with { Values = [Expanded(s, s.Values[0], tokens, ConfigTokens.Proxy, use: ConfigUse.Command)] },
                _ => s,
            };
        }

        bool clear = Find("clearallforwardings")?.Values[0] == "yes";
        ImmutableArray<SshConfigForward> Forwards(string keyword) => clear ? [] :
            [.. _settings.Where(s => s.Keyword == keyword).Select(s => Guard(s, () =>
                ConfigValues.Forward(keyword, s.Values, s.Origin)))];

        Refuse();
        SshConfigKnownHostsCommand? knownHostsCommand = KnownHostsCommand(tokens);
        var unsupported = new List<SshConfigUnsupportedAlgorithm>();
        var algorithms = ResolveAlgorithms(unsupported, out ImmutableArray<string> hostBased);

        SshConfigValue<string>? Single(string keyword) => Find(keyword) is { } s ? new(s.Values[0], s.Origin) : null;
        ImmutableArray<SshConfigValue<string>> Files(string keyword, params string[] defaults) =>
            Find(keyword) is null
                ? [.. defaults.Select(d => new SshConfigValue<string>(Native(d), SshConfigOrigin.Default))]
                : [.. _settings.Where(s => s.Keyword == keyword)
                    .SelectMany(s => s.Values.Where(static v => v != "none").Select(v => new SshConfigValue<string>(Native(v), s.Origin)))];

        string dotSsh = _request.HomeDirectory.TrimEnd('/') + "/.ssh/";
        string system = _request.SystemConfigDirectory.TrimEnd('/') + "/";
        SshConfigValue<string>? command = Single("proxycommand");
        return new SshHostConfiguration
        {
            OriginalHost = _request.Host,
            HostName = host,
            Port = port,
            UserName = user,
            HostKeyAlias = Single("hostkeyalias"),
            IdentityFiles = Files("identityfile", dotSsh + "id_rsa", dotSsh + "id_ecdsa", dotSsh + "id_ecdsa_sk", dotSsh + "id_ed25519",
                dotSsh + "id_ed25519_sk", dotSsh + "id_mldsa44_ed25519"),
            CertificateFiles = Files("certificatefile"),
            UserKnownHostsFiles = Files("userknownhostsfile", dotSsh + "known_hosts", dotSsh + "known_hosts2"),
            GlobalKnownHostsFiles = Files("globalknownhostsfile", system + "ssh_known_hosts", system + "ssh_known_hosts2"),
            Algorithms = algorithms,
            HostBasedAlgorithms = hostBased,
            UnsupportedAlgorithms = [.. unsupported],
            ProxyJump = jumps,
            ProxyCommand = command is null || IsNone(command.Value) ? null : command,
            LocalForwards = Forwards("localforward"),
            RemoteForwards = Forwards("remoteforward"),
            DynamicForwards = Forwards("dynamicforward"),
            Settings = [.. _settings],
            KnownHostsCommand = knownHostsCommand,
        };
    }

    // ssh runs this one itself, with no shell: the line is split as a configuration line is, and each word expanded when it runs
    // (observed). What can be wrong with it is said now.
    private SshConfigKnownHostsCommand? KnownHostsCommand(ConfigTokens tokens)
    {
        if (Find("knownhostscommand") is not { } s || IsNone(s.Values[0]))
        {
            return null;
        }

        return Guard(s, () =>
        {
            ImmutableArray<string> words = [.. ConfigLine.Arguments(s.Values[0], comments: false)];
            // The program is named by the line as written: nothing that varies may make a relative path absolute.
            if (words.IsEmpty || !(words[0].StartsWith('/') || (OperatingSystem.IsWindows() && Path.IsPathFullyQualified(words[0]))))
            {
                throw new FormatException("KnownHostsCommand needs a program named by an absolute path");
            }

            ConfigTokens probe = tokens with { Late = "fHIKt".ToDictionary(static c => c, static _ => "x") };
            foreach (string word in words)
            {
                _ = probe.Expand(word, ConfigTokens.KnownHosts, environment: true, tilde: false, ConfigUse.Command);
            }

            return new SshConfigKnownHostsCommand(words, tokens, s.Origin);
        });
    }

    // "~", %d and the default file names are joined with '/', which leaves a Windows path under the home or system
    // directory with both separators, and these paths are shown in messages.
    private string Native(string path) =>
        OperatingSystem.IsWindows() && (IsUnder(path, _request.HomeDirectory) || IsUnder(path, _request.SystemConfigDirectory))
            ? path.Replace('/', '\\')
            : path;

    private static bool IsUnder(string path, string directory) =>
        directory.Contains('\\', StringComparison.Ordinal) && path.StartsWith(directory, StringComparison.Ordinal);

    private void Replace(SshConfigSetting old, SshConfigSetting with) => _settings[_settings.IndexOf(old)] = with;

    private static SshConfigurationException Error(SshConfigSetting setting, string problem, Exception? inner = null) =>
        new(problem, setting.Origin.File, setting.Origin.Line, setting.Keyword, inner);

    private static T Guard<T>(SshConfigSetting setting, Func<T> work)
    {
        try
        {
            return work();
        }
        catch (FormatException ex)
        {
            throw Error(setting, ex.Message, ex);
        }
    }

    private static string Expanded(SshConfigSetting setting, string value, ConfigTokens tokens, string allowed,
        bool environment = false, bool tilde = false, ConfigUse use = ConfigUse.Text) =>
        Guard(setting, () => tokens.Expand(value, allowed, environment, tilde, use));

    private static string SetEnv(SshConfigSetting setting, string pair, ConfigTokens tokens)
    {
        int equals = pair.IndexOf('=', StringComparison.Ordinal);
        return pair[..(equals + 1)] + Expanded(setting, pair[(equals + 1)..], tokens, ConfigTokens.Standard, environment: true);
    }

    // Only the socket paths of a forwarding take tokens and variables.
    private static string SocketPath(string argument, ConfigTokens tokens) =>
        argument.Contains('/', StringComparison.Ordinal)
            ? tokens.Expand(argument, ConfigTokens.Standard, environment: true, tilde: false, ConfigUse.Path)
            : argument;

    // Ignoring one of these would leave the connection less protected than the file asks, so it is an error instead.
    private void Refuse()
    {
        foreach (SshConfigSetting s in _settings)
        {
            if (ConfigKeywords.All[s.Keyword] != ConfigKeywordClass.Refused)
            {
                continue;
            }

            if (s.Keyword != "proxyusefdpass" || s.Values[0] != "no")
            {
                throw Error(s, $"this library cannot do what \"{s.Keyword}\" asks, and will not ignore it");
            }
        }
    }

    private Algorithms.SshAlgorithmPreferences ResolveAlgorithms(
        List<SshConfigUnsupportedAlgorithm> unsupported, out ImmutableArray<string> hostBased)
    {
        Algorithms.SshAlgorithmPreferences set = _request.Algorithms;
        ImmutableArray<string> Apply(string keyword, ImmutableArray<string> current)
        {
            if (Find(keyword) is not { } s)
            {
                return current;
            }

            var names = new List<string>();
            ImmutableArray<string> result = Guard(s, () => ConfigAlgorithms.Apply(keyword, s.Values[0], current, names));
            unsupported.AddRange(names.Select(n => new SshConfigUnsupportedAlgorithm(keyword, n, s.Origin)));
            return result;
        }

        // ssh_config(5): HostbasedAcceptedAlgorithms starts from the same set as public keys.
        hostBased = Apply("hostbasedacceptedalgorithms", set.PublicKey);
        return set with
        {
            KeyExchange = Apply("kexalgorithms", set.KeyExchange),
            HostKey = Apply("hostkeyalgorithms", set.HostKey),
            PublicKey = Apply("pubkeyacceptedalgorithms", set.PublicKey),
            CertificateAuthority = Apply("casignaturealgorithms", set.CertificateAuthority),
            Ciphers = Apply("ciphers", set.Ciphers),
            Macs = Apply("macs", set.Macs),
            Compression = Find("compression")?.Values[0] switch
            {
                "yes" => ["zlib@openssh.com", "none"],
                "no" => ["none"],
                _ => set.Compression,
            },
        };
    }
}
