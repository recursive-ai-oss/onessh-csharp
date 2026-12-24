using System.Net;
using System.Threading;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client.Configuration;

namespace RecursiveAI.OneSsh.Tests.Configuration;

/// <summary>What the corpus cannot show: errors, refusals, hostile names, permissions and where values come from.</summary>
public sealed class SshConfigTests : IDisposable
{
    private readonly ConfigHome _home = new();

    public void Dispose() => _home.Dispose();

    private async Task<SshConfigurationException> FailsAsync(string config, Func<SshConfigRequest, SshConfigRequest>? change = null) =>
        await Assert.ThrowsAsync<SshConfigurationException>(() => _home.ResolveAsync(config, change));

    [Theory]
    [InlineData("CanonicalDomains a,b")]
    [InlineData("CanonicalDomains -x")]
    [InlineData("CanonicalDomains none x")]
    [InlineData("CanonicalizePermittedCNAMEs foo")]
    [InlineData("CanonicalizePermittedCNAMEs none *:*")]
    [InlineData("CanonicalizeMaxDots -1")]
    [InlineData("CanonicalizeHostname ask")]
    [InlineData("ChannelTimeout session")]
    [InlineData("ChannelTimeout session=x")]
    [InlineData("ChannelTimeout none session=1")]
    [InlineData("KnownHostsCommand relative/path %H")]
    [InlineData("KnownHostsCommand ~/k")]
    [InlineData("KnownHostsCommand ${HOME}/k")]
    [InlineData("KnownHostsCommand /k %z")]
    [InlineData("KnownHostsCommand /k \"open")]
    [InlineData("PermitLocalCommand yes\nLocalCommand x %H")]
    public async Task TheNewKeywordsRefuseWhatSshRefuses(string lines) => await FailsAsync(lines, r => r with { Environment = _ => "/h" });

    [Fact]
    public async Task CanonicalizationSaysWhatItCannotDo()
    {
        const string Config = "CanonicalizeHostname yes\nCanonicalDomains corp.test\n";
        static ValueTask<string?> Nothing(string name, CancellationToken token) => new((string?)null);

        // A file that canonicalizes needs a resolver, and without fallback a name that is nowhere.
        SshConfigurationException error = await FailsAsync(Config);
        Assert.Equal("canonicalizehostname", error.Keyword);
        error = await FailsAsync(Config + "CanonicalizeFallbackLocal no", r => r with { LookupHostName = Nothing });
        Assert.Contains("Could not resolve host \"h1\"", error.Message, StringComparison.Ordinal);

        // With CNAME rules the name that is left is looked up too.
        await FailsAsync(Config + "CanonicalizePermittedCNAMEs *:*", r => r with { LookupHostName = Nothing });

        // What the network calls the host may not carry characters that files, patterns and shells act on.
        error = await FailsAsync(Config + "CanonicalizePermittedCNAMEs *:*",
            r => r with { LookupHostName = (_, _) => new("evil,host;id") });
        Assert.Contains("may not be used", error.Message, StringComparison.Ordinal);

        // Without the rules the name the resolver reports is not taken.
        SshHostConfiguration host = await _home.ResolveAsync(Config, r => r with { LookupHostName = (_, _) => new("other.example") });
        Assert.Equal("h1.corp.test", host.HostName.Value);
    }

    [Fact]
    public async Task ALocalCommandThatMayNotRunIsNotExpanded() => await _home.ResolveAsync("LocalCommand x %H %f");

    // Lines OpenSSH 10.6 also refuses, in a block that applies or not.
    [Theory]
    [InlineData("Bogus yes")]
    [InlineData("GSSAPITokenCheck yes")]
    [InlineData("Port")]
    [InlineData("Port 0")]
    [InlineData("Port 65536")]
    [InlineData("Port ssh")]
    [InlineData("Port==22")]
    [InlineData("Port 1 2")]
    [InlineData("User \"a")]
    [InlineData("User \"\"")]
    [InlineData("User a b")]
    [InlineData("Compression true")]
    [InlineData("BatchMode on")]
    [InlineData("StrictHostKeyChecking maybe")]
    [InlineData("ConnectTimeout h")]
    [InlineData("ConnectTimeout +5")]
    [InlineData("RekeyLimit 15")]
    [InlineData("Ciphers aes128-ctr,foo")]
    [InlineData("Ciphers +*cbc")]
    [InlineData("Ciphers ^aes*")]
    [InlineData("Ciphers ,aes128-ctr")]
    [InlineData("Ciphers aes128-ctr, aes256-ctr")]
    [InlineData("HostKeyAlgorithms foo")]
    [InlineData("LocalForward 8080")]
    [InlineData("LocalForward 0 h:1")]
    [InlineData("LocalForward ::1:80 h:1")]
    [InlineData("LocalForward 80 h:1:2")]
    [InlineData("PermitRemoteOpen a")]
    [InlineData("PermitRemoteOpen any a:1")]
    [InlineData("SendEnv A=1")]
    [InlineData("SetEnv A")]
    [InlineData("UserKnownHostsFile none a")]
    [InlineData("ProxyJump u@h:0")]
    [InlineData("ProxyJump a,,b")]
    [InlineData("ProxyJump @a")]
    [InlineData("Host \"\"")]
    [InlineData("Match bogus x")]
    [InlineData("Match all host x")]
    [InlineData("Match host")]
    [InlineData("Match user \"\"")]
    [InlineData("Match localnetwork 127.0.0.1/8")]
    [InlineData("Match localnetwork !127.0.0.0/8")]
    [InlineData("Include")]
    public async Task MalformedLinesNameTheirPlace(string line)
    {
        SshConfigurationException error = await FailsAsync($"# c\nHost other\n {line}\n");
        Assert.Equal(_home.UserConfig, error.FileName);
        Assert.Equal(3, error.Line);
    }

    [Theory]
    [InlineData("User %z")]
    [InlineData("User %r")]
    [InlineData("Hostname %n")]
    [InlineData("RemoteCommand %")]
    [InlineData("UserKnownHostsFile ${NOPE}/a")]
    [InlineData("UserKnownHostsFile ${}")]
    [InlineData("UserKnownHostsFile ${NOPE")]
    [InlineData("UserKnownHostsFile ~nobody/a")]
    [InlineData("ProxyCommand nc %d")]
    [InlineData("Ciphers -*")]
    public async Task ValuesThatCannotBeResolvedAreErrors(string line) => Assert.Equal(1, (await FailsAsync(line)).Line);

    [Theory]
    [InlineData("ProxyUseFdpass yes", "proxyusefdpass")]
    [InlineData("RefuseConnection \"not from here\"", "refuseconnection")]
    public async Task WhatCannotBeHonouredIsRefused(string line, string keyword)
    {
        SshConfigurationException error = await FailsAsync("Host h1\n " + line);
        Assert.Equal((keyword, 2), (error.Keyword, error.Line));
        if (keyword == "refuseconnection")
        {
            Assert.Contains("not from here", error.Message, StringComparison.Ordinal);
        }
        // Not in a block that does not apply, and not after a harmless first value.
        await _home.ResolveAsync("Host other\n " + line);
    }

    [Theory]
    [InlineData("RevokedHostKeys none\nRevokedHostKeys /k")]
    [InlineData("RequiredRSASize 2048")]
    [InlineData("CanonicalizeHostname no\nCheckHostIP yes\nChannelTimeout session=5m\nCheckHostIP no\nKnownHostsCommand none\nProxyUseFdpass no\nChannelTimeout none")]
    [InlineData("ForwardX11 yes\nControlMaster auto\nVerifyHostKeyDNS ask\nTunnel yes\nGSSAPIKeyExchange yes\nLocalCommand x %f")]
    public async Task HarmlessValuesAreAccepted(string config) => await _home.ResolveAsync(config);

    [Theory]
    [InlineData("-oProxyCommand=x")]
    [InlineData("a b")]
    [InlineData("a\tb")]
    [InlineData("a\nb")]
    [InlineData("a\0b")]
    [InlineData("a;b")]
    [InlineData("a`b")]
    [InlineData("a$b")]
    [InlineData("a&b")]
    [InlineData("a|b")]
    [InlineData("a<b")]
    [InlineData("a>b")]
    [InlineData("a(b")]
    [InlineData("a)b")]
    [InlineData("a{b")]
    [InlineData("a}b")]
    [InlineData("a'b")]
    [InlineData("a\"b")]
    [InlineData("a\\b")]
    [InlineData("a,b")]
    [InlineData("a*b")]
    [InlineData("a?b")]
    [InlineData("a[b")]
    [InlineData("a#b")]
    [InlineData("a!b")]
    [InlineData("a/b")]
    [InlineData("a@b")]
    [InlineData("~a")]
    [InlineData("..")]
    public async Task HostileHostNamesAreRefused(string host) =>
        await Assert.ThrowsAsync<ArgumentException>(() => _home.ResolveAsync(string.Empty, host: host));

    [Theory]
    [InlineData("-l")]
    [InlineData("a -l")]
    [InlineData("a;b")]
    [InlineData("a`b")]
    [InlineData("a$b")]
    [InlineData("a&b")]
    [InlineData("a|b")]
    [InlineData("a<b")]
    [InlineData("a>b")]
    [InlineData("a(b")]
    [InlineData("a{b")]
    [InlineData("a'b")]
    [InlineData("a\"b")]
    [InlineData("a\\b")]
    [InlineData("a\nb")]
    public async Task HostileUserNamesAreRefused(string user) =>
        await Assert.ThrowsAsync<ArgumentException>(() => _home.ResolveAsync(string.Empty, r => r with { UserName = user }));

    // Names a destination may carry, or a file may set, but that no shell may see.
    [Theory]
    [InlineData("ProxyCommand nc %r", "a b", null)]
    [InlineData("ProxyCommand nc %r", "a*", null)]
    [InlineData("ProxyCommand nc %h", null, "Hostname x;y")]
    [InlineData("ProxyCommand nc %r", null, "User \"a b\"")]
    [InlineData("ProxyCommand nc %h", null, "Hostname -x")]
    [InlineData("Match exec \"true %r\"", "a b", null)]
    [InlineData("Match exec \"true %k\"", null, "HostKeyAlias a`b")]
    [InlineData("ProxyJump %h", null, "Hostname x;y")]
    [InlineData("RemoteCommand echo %r", "a b", null)]
    public async Task NamesThatAShellActsOnNeverReachOne(string line, string? user, string? before)
    {
        var commands = new List<string>();
        SshConfigurationException error = await FailsAsync($"{before}\n{line}", r => r with
        {
            UserName = user,
            RunMatchCommand = (c, _) =>
            {
                commands.Add(c.Command);
                return new(true);
            },
        });
        Assert.Contains("may not be used here", error.Message, StringComparison.Ordinal);
        Assert.Empty(commands);
    }

    [Fact]
    public async Task OrdinaryNamesReachACommand()
    {
        // A zone is written with "%", which cmd.exe expands: on Windows it is refused.
        string host = OperatingSystem.IsWindows() ? "fe80::1" : "fe80::1%eth0";
        SshHostConfiguration config = await _home.ResolveAsync("ProxyCommand nc %h %p %r %n",
            r => r with { Host = host, UserName = "a.b-c_d@e+f" });
        Assert.Equal($"nc {host} 22 a.b-c_d@e+f {host}", config.ProxyCommand!.Value);

        if (OperatingSystem.IsWindows())
        {
            SshConfigurationException error = await FailsAsync("ProxyCommand nc %h", r => r with { Host = "fe80::1%eth0" });
            Assert.Contains("may not be used here", error.Message, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("ProxyCommand nc %h", "a%b", "u")]
    [InlineData("ProxyCommand nc %n", "10.0.0.1%b", "u")]
    [InlineData("ProxyCommand nc %h", "name:x%b", "u")]
    [InlineData("ProxyCommand nc %r", "h", "a%b")]
    [InlineData("Match exec \"test %h\"", "a%b", "u")]
    [InlineData("Match exec \"test %r\"", "h", "a%b")]
    public async Task APercentSignReachesACommandOnlyInAZone(string line, string host, string user)
    {
        SshConfigurationException error = await FailsAsync(line, r => r with { Host = host, UserName = user, RunMatchCommand = (_, _) => new(false) });
        Assert.Contains("may not be used here", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("IdentityFile ~/%r", "a/b")]
    [InlineData("IdentityFile ~/%r/k", "..")]
    public async Task NamesCannotWalkAPath(string line, string user) => await FailsAsync(line, r => r with { UserName = user });

    [Fact]
    public async Task MatchExecRunsOnlyThroughTheCallbackAndOnlyWhenItCanMatter()
    {
        const string config = "Match host other exec \"never\"\n Port 1\nMatch exec \"first %h %p\" host h1\n Port 2\n";
        Assert.Equal(3, (await FailsAsync(config)).Line);

        var commands = new List<SshConfigCommand>();
        SshHostConfiguration result = await _home.ResolveAsync(config, r => r with
        {
            RunMatchCommand = (c, _) =>
            {
                commands.Add(c);
                return new(true);
            },
        });
        Assert.Equal(2, result.Port.Value);
        Assert.Equal(new SshConfigCommand("first h1 22", _home.UserConfig, 3), Assert.Single(commands));
    }

    [Fact]
    public async Task ShellRunnerReportsTheExitStatus()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Uses a Unix shell.");
        CancellationToken token = TestContext.Current.CancellationToken;
        Assert.True(await SshConfig.RunShellCommandAsync(new("yes | head -c 200000", "f", 1), token));
        Assert.False(await SshConfig.RunShellCommandAsync(new("exit 3", "f", 1), token));
        await Assert.ThrowsAsync<SshConfigurationException>(async () => await SshConfig.RunShellCommandAsync(new("kill -9 $$", "f", 1), token));
    }

    // The last hop (%j) is asked for while other values are expanded, before ProxyJump's own turn.
    [Theory]
    [InlineData("User u\nProxyJump %k")]
    [InlineData("ProxyJump %k\nUser u")]
    [InlineData("ProxyJump %k\nMatch exec \"true\"\n  Port 1")]
    [InlineData("ProxyJump %k\nInclude none-here")]
    public async Task AnUnknownTokenInProxyJumpNamesItsLine(string config)
    {
        SshConfigurationException error = await FailsAsync(config);
        Assert.Equal("proxyjump", error.Keyword, ignoreCase: true);
    }

    [Fact]
    public async Task ResultNamesWhereEachValueCameFrom()
    {
        _home.Write(_home.SystemConfig, "Compression yes\nPort 9\n");
        _home.Write("inc", "User u\n");
        SshHostConfiguration config = await _home.ResolveAsync("Include inc\nPort 7\n", r => r with { Host = "H1" });
        Assert.Equal(new SshConfigOrigin(SshConfigOriginKind.File, _home.UserConfig, 2), config.Port.Origin);
        Assert.Equal(new SshConfigOrigin(SshConfigOriginKind.File, Path.Combine(_home.Home, ".ssh", "inc"), 1), config.UserName.Origin);
        Assert.Equal(SshConfigOriginKind.Request, config.HostName.Origin.Kind);
        Assert.Equal(_home.SystemConfig, config.Settings.Single(s => s.Keyword == "compression").Origin.File);
        Assert.All(config.IdentityFiles, f => Assert.Equal(SshConfigOriginKind.Default, f.Origin.Kind));
        Assert.Equal(["zlib@openssh.com", "none"], config.Algorithms.Compression);
    }

    [Fact]
    public async Task AlgorithmsTheLibraryLacksAreReportedAndFailOnlyWhenNothingIsLeft()
    {
        SshHostConfiguration config = await _home.ResolveAsync("HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519");
        Assert.Equal(["ssh-ed25519"], config.Algorithms.HostKey);
        SshConfigUnsupportedAlgorithm unsupported = Assert.Single(config.UnsupportedAlgorithms);
        Assert.Equal(("hostkeyalgorithms", "ssh-mldsa44-ed25519", 1), (unsupported.Keyword, unsupported.Name, unsupported.Origin.Line));

        SshConfigurationException error = await FailsAsync("HostKeyAlgorithms ssh-mldsa44-ed25519");
        Assert.Contains("ssh-mldsa44-ed25519", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ModifiersChangeTheRequestsSets()
    {
        SshHostConfiguration config = await _home.ResolveAsync("MACs +hmac-md5\nCiphers ^aes256-gcm@openssh.com",
            r => r with { Algorithms = SshAlgorithms.Fips(SshRole.Client) });
        Assert.Equal([.. SshAlgorithms.Fips(SshRole.Client).Macs, "hmac-md5"], config.Algorithms.Macs);
        Assert.Equal("aes256-gcm@openssh.com", config.Algorithms.Ciphers[0]);
    }

    [Fact]
    public async Task LaterMatchesSeeTheUsersVariablesButNotItsTokens()
    {
        SshHostConfiguration config = await _home.ResolveAsync("User ${WHO}-%h\nMatch user bob-%h\n Port 5",
            r => r with { Environment = _ => "bob" });
        Assert.Equal(("bob-h1", 5), (config.UserName.Value, config.Port.Value));
    }

    [Fact]
    public async Task LocalNetworkNeedsAddresses()
    {
        const string config = "Match localnetwork 192.0.2.0/24\n Port 5\n";
        await FailsAsync(config);
        Assert.Equal(5, (await _home.ResolveAsync(config, r => r with { LocalAddresses = [IPAddress.Parse("192.0.2.7")] })).Port.Value);
    }

    [Theory]
    [InlineData("660")]
    [InlineData("606")]
    [InlineData("666")]
    public async Task FilesOthersCanWriteAreRefused(string octal)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permissions.");
        var mode = (UnixFileMode)Convert.ToInt32(octal, 8);
        _home.Write(_home.UserConfig, "Port 5");
        ConfigHome.SetMode(_home.UserConfig, mode);
        SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(() => SshConfig.ResolveAsync(_home.Request()));
        Assert.Contains("permissions", error.Message, StringComparison.Ordinal);

        // As ssh does, the system's file and one the caller chose not to check are read all the same.
        SshConfigRequest unchecked_ = _home.Request() with { Files = [new SshConfigFile(_home.UserConfig) { CheckPermissions = false }] };
        Assert.Equal(5, (await SshConfig.ResolveAsync(unchecked_)).Port.Value);
        SshConfigRequest system = _home.Request() with { Files = [new SshConfigFile(_home.UserConfig, SshConfigScope.System)] };
        Assert.Equal(5, (await SshConfig.ResolveAsync(system)).Port.Value);

        // Included files are always checked, through a link too.
        string included = _home.Write("inc", "Port 6");
        ConfigHome.SetMode(included, mode);
        File.CreateSymbolicLink(Path.Combine(_home.Home, ".ssh", "link"), included);
        _home.Write(_home.SystemConfig, "Include " + Path.Combine(_home.Home, ".ssh", "link"));
        await Assert.ThrowsAsync<SshConfigurationException>(() => SshConfig.ResolveAsync(_home.Request() with
        {
            Files = [new SshConfigFile(_home.SystemConfig, SshConfigScope.System)],
        }));
    }

    [Fact]
    public async Task AnotherUsersFileIsRefused()
    {
        // Needs a file that belongs to neither this user nor root, which only some machines have lying about.
        // Owned by the manual page indexer on Debian and its relatives.
        string? other = OperatingSystem.IsLinux() && Directory.Exists("/var/cache/man")
            ? Directory.EnumerateFiles("/var/cache/man", "CACHEDIR.TAG", SearchOption.AllDirectories).FirstOrDefault()
            : null;
        Assert.SkipUnless(other is not null && Environment.UserName != "man", "No such file.");
        SshConfigurationException error = await Assert.ThrowsAsync<SshConfigurationException>(() =>
            SshConfig.ResolveAsync(_home.Request() with { Files = [new SshConfigFile(other!)] }));
        Assert.Contains("bad owner", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MissingAndSpecialFiles()
    {
        Assert.Equal(22, (await SshConfig.ResolveAsync(_home.Request())).Port.Value);
        await Assert.ThrowsAsync<SshConfigurationException>(() =>
            SshConfig.ResolveAsync(_home.Request() with { Files = [new SshConfigFile(_home.UserConfig) { Required = true }] }));
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix devices.");
        await FailsAsync("Include /dev/null");
        await SshConfig.ResolveAsync(_home.Request() with { Files = [new SshConfigFile("/dev/null") { CheckPermissions = false }] });
    }

    [Fact]
    public async Task IncludesAreBounded()
    {
        for (int i = 1; i <= 16; i++)
        {
            _home.Write($"n{i}", i == 16 ? "Port 21" : $"Include n{i + 1}");
        }

        Assert.Equal(21, (await _home.ResolveAsync("Include n1")).Port.Value);
        _home.Write("n16", "Include n17");
        _home.Write("n17", "Port 22");
        Assert.Contains("too deeply", (await FailsAsync("Include n1")).Message, StringComparison.Ordinal);
        _home.Write("loop", "Include loop loop");
        await FailsAsync("Include loop");
        await FailsAsync("#" + new string('x', 1024 * 1024));
        await FailsAsync("Port 1\0");
    }

    [Fact]
    public async Task SystemFilesCannotIncludeFromAHomeDirectory()
    {
        _home.Write(_home.SystemConfig, "Include ~/x");
        await Assert.ThrowsAsync<SshConfigurationException>(() => SshConfig.ResolveAsync(_home.Request()));
    }

    [Fact]
    public async Task HostileLinesOnlyRaiseTheTypedError()
    {
        var random = new Random(7);
        string[] words =
        [
            "Host", "Match", "exec", "final", "canonical", "all", "user", "localnetwork", "Include", "Port", "Hostname", "ProxyJump",
            "LocalForward", "Ciphers", "SetEnv", "SendEnv", "%h", "%", "${", "}", "~", "\"", "'", "\\", "=", "#", "!", "*", "?", "[", "]", ",",
            ":", "/", "@", "-", "+", "^", "ssh://", "22", "h1", " ", " ", " ", "\n",
        ];
        for (int round = 0; round < 1500; round++)
        {
            string config = string.Concat(Enumerable.Range(0, random.Next(1, 20)).Select(_ => words[random.Next(words.Length)] + (random.Next(3) == 0 ? "" : " ")));
            // Include would read whatever the words name; keep it inside the scratch directory.
            config = config.Replace("Include", "Include inc-", StringComparison.Ordinal);
            try
            {
                await _home.ResolveAsync(config, r => r with { LocalAddresses = [], RunMatchCommand = (_, _) => new(false) });
            }
            catch (SshConfigurationException)
            {
            }
        }
    }
}
