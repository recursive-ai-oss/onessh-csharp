using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Terminal;

using System.Text;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>What the one-line calls take from the user's ssh environment: who the user is, the ssh_config files and the identity
/// files they name. Every variable comes through <paramref name="variable"/>, so tests point it elsewhere.</summary>
/// <param name="variable">One environment variable, or null.</param>
/// <param name="variableNames">The names of all of them, for <c>SendEnv</c>.</param>
/// <param name="systemDirectory">Where the system's <c>ssh_config</c> is; null for the platform's place.</param>
/// <param name="agentListTimeout">How long the agent may take to list its keys; null for 10 seconds.</param>
/// <param name="agentSignTimeout">How long it may take to sign, which includes waiting for a user to confirm; null for 60
/// seconds, within the 120 a server allows for logging in.</param>
internal sealed class SshEnvironment(
    Func<string, string?> variable, Func<IEnumerable<string>>? variableNames = null, string? systemDirectory = null,
    TimeSpan? agentListTimeout = null, TimeSpan? agentSignTimeout = null)
{
    private const long MaxKeyFileBytes = KeyFile.MaxBytes;
    private const int MaxJumps = 10;

    public static SshEnvironment Process { get; } = new(
        Environment.GetEnvironmentVariable, static () => Environment.GetEnvironmentVariables().Keys.Cast<string>())
    { UsesAskPass = true };

    /// <summary>With no <see cref="Prompts"/>, questions go to the program <c>SSH_ASKPASS</c> names, apart from those about an
    /// unknown host key: the one-line calls refuse those.</summary>
    public bool UsesAskPass { get; init; }

    /// <summary>The resolver <c>CanonicalizeHostname</c> asks.</summary>
    public Func<string, CancellationToken, ValueTask<string?>> LookupHostName { get; init; } = SshConfig.LookupHostNameAsync;

    /// <summary>How long a <c>KnownHostsCommand</c> may run.</summary>
    public TimeSpan KnownHostsCommandTimeout { get; init; } = KnownHostsCommand.DefaultTimeout;

    /// <summary>Whether there is a terminal; null looks for the process's own. Decides whether <c>ssh</c> would use
    /// <c>SSH_ASKPASS</c>.</summary>
    public Func<bool>? Terminal { get; init; }

    // The next three are what a caller of SshConfiguredClient adds; the one-line calls set none of them.

    /// <summary>The configuration files to read instead of the user's and the system's.</summary>
    public ImmutableArray<SshConfigFile>? Files { get; init; }

    /// <summary>Options for the destination itself, not for its jump hosts (ssh(1) -J).</summary>
    public ImmutableArray<string> Options { get; init; } = [];

    /// <summary>Whom to ask; null never asks.</summary>
    public SshPrompts? Prompts { get; init; }

    public SshEnvironment With(ImmutableArray<SshConfigFile>? files, ImmutableArray<string> options, SshPrompts? prompts) =>
        new(variable, variableNames, systemDirectory, agentListTimeout, agentSignTimeout)
        {
            Files = files,
            Options = options,
            Prompts = prompts,
            Terminal = Terminal,
            KnownHostsCommandTimeout = KnownHostsCommandTimeout,
            LookupHostName = LookupHostName,
        };

    public string Home =>
        NonEmpty(variable("HOME"))
        ?? NonEmpty(variable("USERPROFILE"))
        ?? NonEmpty(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))
        ?? throw new InvalidOperationException("There is no home directory to read the ssh files from; set HOME or use SshConnection with explicit settings.");

    public string? Shell => variable("SHELL");

    public string UserName =>
        NonEmpty(variable("USER")) ?? NonEmpty(variable("LOGNAME")) ?? NonEmpty(variable("USERNAME")) ?? Environment.UserName;

    private string SystemDirectory => systemDirectory
        ?? (OperatingSystem.IsWindows()
            ? Path.Combine(NonEmpty(variable("ProgramData")) ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh")
            // A phone has no system-wide ssh files, and an iOS simulator shows the Mac's, which are not the app's to follow (and
            // which .NET for iOS fails to read for a user in many groups). So iOS looks in a folder of the app that is not there.
            : (OperatingSystem.IsIOS() && !OperatingSystem.IsMacCatalyst()) || OperatingSystem.IsTvOS()
                ? Path.Combine(Home, ".ssh", "system")
                : "/etc/ssh");

    /// <summary>What the user's and the system's ssh_config say for a destination, as <c>ssh</c> reads them.</summary>
    public async Task<SshHostConfiguration> ResolveAsync(
        SshDestination destination, string? command, CancellationToken cancellationToken, SshConfigSessionType? session = null,
        ImmutableArray<string>? options = null)
    {
        BrowserGuard.ThrowIfBrowser("The one-line Ssh calls read the files of an ssh environment, which a browser does not have; use SshConnection.ConnectAsync with SshClientSettings.");
        string home = Home;
        string system = SystemDirectory;
        return await SshConfig.ResolveAsync(
            new SshConfigRequest
            {
                Host = destination.Host,
                UserName = destination.User,
                Port = destination.Port,
                Command = command,
                SessionType = session,
                Options = options ?? [],
                Files = Files ??
                [
                    new SshConfigFile(Path.Combine(home, ".ssh", "config")),
                    new SshConfigFile(Path.Combine(system, "ssh_config"), SshConfigScope.System),
                ],
                LocalUserName = UserName,
                HomeDirectory = home,
                SystemConfigDirectory = system,
                LocalUserId = OperatingSystem.IsWindows() || OperatingSystem.IsBrowser()
                    ? null
                    : (await ConfigFileReader.UserIdAsync(cancellationToken).ConfigureAwait(false)).ToString(CultureInfo.InvariantCulture),
                LocalHostName = LocalHostName(),
                LocalAddresses = LocalAddresses(),
                Environment = variable,
                RunMatchCommand = SshConfig.RunShellCommandAsync,
                LookupHostName = LookupHostName,
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The settings of a connection as the configuration says, its jump hosts included, each resolved for itself. The
    /// keys loaded are added to <paramref name="keys"/>, for the caller to dispose once connected.</summary>
    public async Task<SshClientSettings> SettingsAsync(
        SshHostConfiguration host, List<SshPublicKeyCredential> keys, CancellationToken cancellationToken)
    {
        var refusals = new Pkcs11Credentials.Refusals();
        SshClientSettings settings = await HostSettingsAsync(host, keys, refusals, cancellationToken).ConfigureAwait(false);
        ImmutableArray<SshClientSettings> jumps = await JumpsAsync(host, keys, [], refusals, cancellationToken).ConfigureAwait(false);
        return jumps.IsEmpty ? settings : settings with { JumpHosts = jumps, OpenTransport = null };
    }

    private async Task<SshClientSettings> HostSettingsAsync(
        SshHostConfiguration host, List<SshPublicKeyCredential> keys, Pkcs11Credentials.Refusals refusals,
        CancellationToken cancellationToken)
    {
        var notes = new CredentialNotes();
        SshPrompts? prompts = Prompts
            ?? (UsesAskPass ? AskPass.Prompts(variable, Terminal ?? HasTerminal, notes.Add) : null);
        if (host.GetValue("batchmode") == "yes")
        {
            prompts = null;
        }

        List<SshPublicKeyCredential> credentials = [];
        if (ConfigConnection.PublicKeyDisabledBy(host) is { } disabled)
        {
            notes.Add($"{disabled.Origin} turns public key authentication off.");
        }
        else
        {
            credentials = await CredentialsAsync(host, notes, prompts, refusals, cancellationToken).ConfigureAwait(false);
            keys.AddRange(credentials);
        }

        List<SshHostBasedCredential> hostBased = await HostBasedAsync(host, notes, cancellationToken).ConfigureAwait(false);
        keys.AddRange(hostBased.Select(h => h.HostKey));

        KnownHostsCommand? command = host.KnownHostsCommand is { } line
            ? new KnownHostsCommand(line, KnownHostsCommandTimeout)
            : null;
        SshHostKeyVerifiers.KnownHostsVerifier known = ConfigConnection.HostKeys(host, command);
        ISshHostKeyVerifier hostKeys = known;
        // Only a caller's own prompts are asked about a host key: the one-line calls never accept an unknown one.
        if (Prompts is not null && prompts is not null && host.StrictHostKeyChecking == SshConfigHostKeyChecking.Ask)
        {
            hostKeys = new AskingHostKeyVerifier(hostKeys, ConfigConnection.RecordingHostKeys(host, command), prompts.ConfirmHostKey);
        }

        hostKeys = ConfigConnection.CheckingAddress(host, known, hostKeys);

        // ssh tries Kerberos first unless PreferredAuthentications puts public keys before it.
        ImmutableArray<SshCredential> all = [.. credentials];
        if (ConfigConnection.Gssapi(host) is { } gssapi)
        {
            all = gssapi.AfterPublicKeys ? all.Add(gssapi.Credential) : all.Insert(0, gssapi.Credential);
        }

        if (hostBased.Count > 0)
        {
            all = Ordered(host, [.. hostBased, .. all]);
        }

        // What a person has to answer comes last.
        if (prompts is not null)
        {
            all = [.. all, .. Asked(host, prompts)];
        }

        if (host.GetValues("revokedhostkeys") is { IsEmpty: false } revoked && revoked is not ["none"])
        {
            hostKeys = new RevokedHostKeyVerifier(hostKeys, revoked);
        }

        var verifier = new ConfiguredHostKeyVerifier(
            hostKeys, host.HostKeyAlias?.Value, host.Settings.Any(s => s.Keyword == "hostkeyalgorithms"));
        // HostKeyAlgorithms fixes the order, and then ssh does not ask the command for it (observed).
        if (command is not null && !host.Settings.Any(s => s.Keyword == "hostkeyalgorithms"))
        {
            string? alias = host.HostKeyAlias?.Value;
            verifier.Prepare = (name, port, token) => known.PrepareOrderAsync(
                alias ?? name, alias is null ? port : KnownHostName.DefaultPort, token);
        }

        return CreateSettings(host, all, verifier) with
        {
            SessionDefaults = ConfigConnection.SessionDefaults(host, variable("TERM")),
            Notes = notes,
            HandshakeTimeout = host.ConnectTimeout is { } timeout && timeout > TimeSpan.Zero
                ? TimeSpan.FromSeconds(Math.Min(timeout.TotalSeconds, 86400))
                : null,
        };
    }

    // ssh tries the methods in PreferredAuthentications order; by default host-based comes before public keys.
    private static ImmutableArray<SshCredential> Ordered(SshHostConfiguration host, ImmutableArray<SshCredential> credentials)
    {
        string[] preferred = (host.GetValue("preferredauthentications") ?? "gssapi-with-mic,hostbased,publickey").Split(',');
        return [.. credentials.OrderBy(c => Array.IndexOf(preferred, c.Method))];
    }

    // ssh_config(5) HostbasedAuthentication. ssh signs with the host's key through the setuid ssh-keysign helper; there is none
    // here, so the method works only where this process can read a host key itself.
    private async Task<List<SshHostBasedCredential>> HostBasedAsync(
        SshHostConfiguration host, CredentialNotes notes, CancellationToken cancellationToken)
    {
        var result = new List<SshHostBasedCredential>();
        if (host.GetValue("hostbasedauthentication") != "yes" || OperatingSystem.IsBrowser()
            || (host.GetValue("preferredauthentications") is { } preferred && !preferred.Split(',').Contains("hostbased")))
        {
            return result;
        }

        ImmutableArray<string> algorithms = host.HostBasedAlgorithms;
        var keys = new List<(int Rank, SshPublicKeyCredential Key)>();
        var problems = new List<string>();
        foreach (string name in new[] { "ssh_host_ed25519_key", "ssh_host_ecdsa_key", "ssh_host_rsa_key" })
        {
            string path = Path.Combine(SystemDirectory, name);
            try
            {
                var file = new FileInfo(path);
                if (!file.Exists || FileSize.Of(file) > MaxKeyFileBytes)
                {
                    continue;
                }

                ISigningKey signer;
                using (KeyFile parsed = ReadKeyFile(path))
                {
                    if (parsed.IsEncrypted)
                    {
                        problems.Add($"{path} is encrypted");
                        continue;
                    }

                    signer = parsed.Open(default);
                }

                SshPublicKey publicKey = SshPublicKey.FromPublicKeyInfo(signer.PublicKey);

                SshCertificate? certificate = ReadSmallFile(path + "-cert.pub") is { } line
                    ? ParseCertificate(line, SshCertificateType.Host)
                    : null;
                bool used = false;
                foreach (SshCertificate? offer in new[] { certificate, null }.Distinct())
                {
                    for (int rank = 0; rank < algorithms.Length; rank++)
                    {
                        if (SshSignatures.IsCertificateAlgorithm(algorithms[rank]) == (offer is not null)
                            && SshSignatures.Fits(publicKey, SshSignatures.BaseAlgorithm(algorithms[rank])))
                        {
                            var credential = new SshPublicKeyCredential(signer, publicKey, offer);
                            keys.Add((rank, credential));
                            used = true;
                            break;
                        }
                    }
                }

                if (!used)
                {
                    (signer as IDisposable)?.Dispose();
                    problems.Add($"HostbasedAcceptedAlgorithms names no algorithm of {path}");
                }
            }
            catch (UnauthorizedAccessException)
            {
                problems.Add($"{path} cannot be read");
            }
            catch (Exception ex) when (ex is IOException or FormatException or CryptographicException or ArgumentException
                or NotSupportedException or SshParseException)
            {
                problems.Add($"{path} could not be used as a key");
            }
        }

        if (keys.Count == 0)
        {
            string why = problems.Count > 0 ? string.Join("; ", problems) : $"there is no host key in {SystemDirectory}";
            notes.Add($"HostbasedAuthentication was passed over: {why}. There is no ssh-keysign helper here; run as a user that can read a host key.");
            return result;
        }

        string clientHost = await ClientHostNameAsync(host, cancellationToken).ConfigureAwait(false);
        result.AddRange(keys.OrderBy(k => k.Rank)
            .Select(k => new SshHostBasedCredential(k.Key, clientHost, UserName) { Algorithms = algorithms }));
        return result;
    }

    // ssh names itself by what the local address of the connection resolves to, with a final dot (observed against OpenSSH 10.6).
    // The server compares that with the address it sees, unless HostbasedUsesNameFromPacketOnly is set.
    private static async Task<string> ClientHostNameAsync(SshHostConfiguration host, CancellationToken cancellationToken)
    {
        string? name = null;
        try
        {
            if (host.ProxyCommand is null && host.ProxyJump.IsEmpty)
            {
                // Connecting a datagram socket picks the local address and sends nothing.
                using var socket = new Socket(SocketType.Dgram, ProtocolType.Udp);
                await socket.ConnectAsync(host.HostName.Value, host.Port.Value, cancellationToken).ConfigureAwait(false);
                IPAddress local = ((IPEndPoint)socket.LocalEndPoint!).Address;
                local = local.IsIPv4MappedToIPv6 ? local.MapToIPv4() : local;
                name = (await Dns.GetHostEntryAsync(local.ToString(), cancellationToken).ConfigureAwait(false)).HostName;
            }
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException or PlatformNotSupportedException)
        {
        }

        if (string.IsNullOrEmpty(name))
        {
            string own = LocalHostName() ?? "localhost";
            try
            {
                name = (await Dns.GetHostEntryAsync(own, cancellationToken).ConfigureAwait(false)).HostName;
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
                name = own;
            }
        }

        return name.TrimEnd('.') + ".";
    }

    /// <summary>Whether this process has a terminal that could be asked on.</summary>
    internal static bool HasTerminal()
    {
        if (OperatingSystem.IsBrowser())
        {
            return false;
        }

        try
        {
            using SshConsole? terminal = SshConsole.OpenTerminal();
            return terminal is not null;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }

    // ssh_config(5): the methods that need the user, in PreferredAuthentications order, each as often as
    // NumberOfPasswordPrompts allows. Without the keyword, keyboard-interactive comes before password.
    private static List<SshCredential> Asked(SshHostConfiguration host, SshPrompts prompts)
    {
        string user = host.UserName.Value;
        string name = host.HostKeyAlias?.Value ?? host.HostName.Value;
        int times = PasswordPrompts(host);
        var result = new List<SshCredential>();
        foreach (string method in (host.GetValue("preferredauthentications") ?? "keyboard-interactive,password").Split(','))
        {
            SshCredential? credential = method switch
            {
                "password" when host.GetValue("passwordauthentication") != "no" =>
                    new SshPasswordCredential(token => prompts.Password(user, name, token)),
                "keyboard-interactive" when host.GetValue("kbdinteractiveauthentication") != "no" =>
                    new SshKeyboardInteractiveCredential((title, instruction, questions, token) =>
                        prompts.KeyboardInteractive(user, name, title, instruction, questions, token)),
                _ => null,
            };
            if (credential is not null && !result.Exists(c => c.Method == credential.Method))
            {
                result.AddRange(Enumerable.Repeat(credential, times));
            }
        }

        return result;
    }

    // ssh_config(5) NumberOfPasswordPrompts, which ssh applies to passphrases as well (observed against OpenSSH 10.6).
    private static int PasswordPrompts(SshHostConfiguration host) =>
        Math.Clamp(int.Parse(host.GetValue("numberofpasswordprompts") ?? "3", CultureInfo.InvariantCulture), 0, 10);

    // An encrypted key opened at once, for as many tries as asked; null when it is not to be used.
    private static async Task<ISigningKey?> OpenNowAsync(
        string path, SshPrompts prompts, int attempts, CancellationToken cancellationToken)
    {
        try
        {
            using KeyFile file = ReadKeyFile(path);
            for (int attempt = 0; attempt < attempts; attempt++)
            {
                if (await prompts.Passphrase(path, cancellationToken).ConfigureAwait(false) is not { } typed)
                {
                    break;
                }

                try
                {
                    return file.Open(typed);
                }
                catch (PkcsPasswordException)
                {
                }
                finally
                {
                    Array.Clear(typed);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SshParseException or NotSupportedException
            or ArgumentException)
        {
        }

        return null;
    }

    // An encrypted key that asks for its passphrase once the server has accepted it; null when the file cannot be used so.
    private static SshPublicKeyCredential? Encrypted(string path, SshCertificate? certificate, SshPrompts prompts, int attempts)
    {
        try
        {
            return SshCredential.PrivateKeyFile(path, token => prompts.Passphrase(path, token), certificate, attempts);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SshParseException or NotSupportedException
            or ArgumentException)
        {
            return null;
        }
    }

    // ssh runs "ssh -J a -W ... b" for "ProxyJump a,b": the first host's own ProxyJump or ProxyCommand applies, and those of the
    // later ones do not (observed against OpenSSH 10.6).
    private async Task<ImmutableArray<SshClientSettings>> JumpsAsync(
        SshHostConfiguration host, List<SshPublicKeyCredential> keys, HashSet<(string, string, int)> through,
        Pkcs11Credentials.Refusals refusals, CancellationToken cancellationToken)
    {
        var chain = ImmutableArray.CreateBuilder<SshClientSettings>();
        SshConfigOrigin? origin = host.Settings.FirstOrDefault(s => s.Keyword == "proxyjump")?.Origin;
        SshConfigurationException Error(string problem, Exception? inner = null) =>
            new(problem, origin?.File, origin?.Line ?? 0, "proxyjump", inner);

        foreach (SshConfigJump jump in host.ProxyJump)
        {
            SshHostConfiguration hop;
            try
            {
                hop = await ResolveAsync(new SshDestination(jump.User, jump.Host, jump.Port), command: null, cancellationToken, SshConfigSessionType.None)
                    .ConfigureAwait(false);
            }
            catch (ArgumentException ex)
            {
                throw Error($"a jump host cannot be used: {ex.Message}", ex);
            }

            ConfigConnection.Check(hop, carriesOnly: true);
            bool first = chain.Count == 0;

            // A file that sends every host through a jump host would send the jump host through itself.
            if (first && (!through.Add((hop.UserName.Value, hop.HostName.Value, hop.Port.Value)) || through.Count > MaxJumps))
            {
                throw Error($"the jump hosts lead back to {jump.Host}, or are more than {MaxJumps}");
            }

            SshClientSettings settings = await HostSettingsAsync(hop, keys, refusals, cancellationToken).ConfigureAwait(false);
            if (!first)
            {
                // Reached through the one before.
                settings = settings with { OpenTransport = null };
            }
            else if (await JumpsAsync(hop, keys, through, refusals, cancellationToken).ConfigureAwait(false) is { IsEmpty: false } before)
            {
                settings = settings with { JumpHosts = before, OpenTransport = null };
            }

            chain.Add(settings);
            if (chain.Count > MaxJumps)
            {
                throw Error($"there are more than {MaxJumps} jump hosts");
            }
        }

        return chain.ToImmutable();
    }

    public SshClientSettings CreateSettings(SshHostConfiguration host, IEnumerable<SshCredential> credentials, ISshHostKeyVerifier hostKeys)
    {
        TimeSpan attempt = host.ConnectTimeout is { } set && set > TimeSpan.Zero
            ? TimeSpan.FromSeconds(Math.Min(set.TotalSeconds, 86400))
            : TimeSpan.FromSeconds(30);
        return new SshClientSettings
        {
            Host = host.HostName.Value,
            Port = host.Port.Value,
            UserName = host.UserName.Value,
            HostKeyVerifier = hostKeys,
            // The setting may only raise the floor.
            MinimumRsaKeyBits = Math.Max(SshClientSettings.SmallestRsaKeyBits,
                int.Parse(host.GetValue("requiredrsasize") ?? "0", CultureInfo.InvariantCulture)),
            Credentials = [.. credentials],
            Algorithms = host.Algorithms,
            Limits = ConfigConnection.Limits(host),
            ConnectTimeout = TimeSpan.FromSeconds(Math.Min(ConfigConnection.Attempts(host) * (attempt.TotalSeconds + 1), 86400)),
            OpenTransport = host.ProxyCommand is { } proxy
                ? SshProxyCommand.Transport(proxy.Value, variable("SHELL"))
                : ConfigConnection.Transport(host, attempt),
            Environment = ConfigConnection.Environment(host, variableNames?.Invoke() ?? [], variable),
            ForwardAgentSocket = ForwardedAgent(host),
            X11 = ConfigConnection.ForwardsX11(host) ? X11Display() : null,
            KeystrokeInterval = ConfigConnection.KeystrokeInterval(host),
            StreamLocalBindMask = (UnixFileMode)Convert.ToInt32(host.GetValue("streamlocalbindmask"), 8),
            StreamLocalBindUnlink = host.GetValue("streamlocalbindunlink") == "yes",
            ChannelTimeouts = ConfigConnection.ChannelTimeouts(host),
        };
    }

    /// <summary>Trusted forwarding of this environment's display, or null when it has none.</summary>
    public SshX11Forwarding? X11Display() =>
        NonEmpty(variable("DISPLAY")) is { } display && SshX11Forwarding.IsDisplay(display)
            ? SshX11Forwarding.Trusted(display, NonEmpty(variable("XAUTHORITY")) ?? Path.Combine(Home, ".Xauthority"))
            : null;

    /// <summary>The public key credentials for a connection, in the order ssh offers them (observed against OpenSSH 10.6): the
    /// <c>CertificateFile</c> certificates the agent does not hold; the agent's keys and certificates that the configuration names,
    /// in the agent's order; the agent's others, certificates first, unless <c>IdentitiesOnly</c>; then the identity files the
    /// agent does not hold, each followed by its <c>-cert.pub</c> when there is no <c>CertificateFile</c>. The keys of the
    /// <c>PKCS11Provider</c>'s tokens come after the agent's, and only those the configuration names under
    /// <c>IdentitiesOnly</c>. Why something was left
    /// out goes into <paramref name="notes"/>.</summary>
    public async Task<List<SshPublicKeyCredential>> CredentialsAsync(
        SshHostConfiguration host, CredentialNotes notes, SshPrompts? prompts, Pkcs11Credentials.Refusals refusals,
        CancellationToken cancellationToken)
    {
        bool configured = !host.CertificateFiles.IsEmpty;
        List<Identity> files = LoadIdentities(host.IdentityFiles, besideCertificates: !configured);
        List<(string Path, SshCertificate Certificate)> certificates = LoadCertificates(host.CertificateFiles, notes);
        (List<AgentEntry> entries, AgentSigningKey.Agent? agent) = await ListAgentAsync(host, notes, cancellationToken).ConfigureAwait(false);

        // What the configuration names, by the exact blob: a plain key and its certificate are named separately.
        HashSet<string> named =
        [
            .. certificates.Select(c => Id(c.Certificate.Blob)),
            .. files.SelectMany(f => new[] { f.Certificate ?? f.Beside }).OfType<SshCertificate>().Select(c => Id(c.Blob)),
            .. files.Where(f => f.Certificate is null && f.PublicKey is not null).Select(f => Id(f.PublicKey!.Blob)),
        ];
        bool only = host.GetValue("identitiesonly") == "yes";
        List<AgentEntry> offerable = [.. entries.Where(e => !only || named.Contains(Id(e.Blob)))];
        HashSet<SshPublicKey> fromAgent = [.. offerable.Select(e => e.Key)];
        List<SshPublicKeyCredential> tokens = await TokenKeysAsync(host, notes, prompts, refusals, cancellationToken).ConfigureAwait(false);

        var result = new List<SshPublicKeyCredential>();
        var offered = new HashSet<string>();

        // A file that opens without a passphrase signs itself, so an agent that refuses cannot lose the key.
        ISigningKey? Signer(SshPublicKey key) =>
            files.Find(f => f.Key is not null && key.Equals(f.PublicKey))?.Key
            ?? (agent is not null && fromAgent.Contains(key) && !OperatingSystem.IsBrowser() ? new AgentSigningKey(agent, key) : null)
            ?? tokens.Find(t => key.Equals(t.PublicKey))?.SigningKey;

        bool Add(SshPublicKey key, SshCertificate? certificate, string source)
        {
            string id = Id(certificate?.Blob ?? key.Blob);
            if (offered.Contains(id))
            {
                return true;
            }

            if (Signer(key) is not { } signer)
            {
                return false;
            }

            offered.Add(id);
            if (certificate is not null && !certificate.IsValidAt(DateTimeOffset.UtcNow))
            {
                notes.Add($"The certificate {source} is expired or not yet valid.");
            }

            result.Add(new SshPublicKeyCredential(signer, key, certificate));
            return true;
        }

        HashSet<string> inAgent = [.. offerable.Select(e => Id(e.Blob))];
        foreach ((string path, SshCertificate certificate) in certificates)
        {
            if (!inAgent.Contains(Id(certificate.Blob)) && !Add(certificate.PublicKey, certificate, path))
            {
                notes.Add($"{path} was not used: there is no private key for it.");
            }
        }

        foreach (AgentEntry entry in offerable.Where(e => named.Contains(Id(e.Blob)))
            .Concat(offerable.Where(e => !named.Contains(Id(e.Blob))).OrderBy(e => e.Certificate is null)))
        {
            Add(entry.Key, entry.Certificate, "in the ssh-agent");
        }

        foreach (SshPublicKeyCredential token in tokens.Where(t => !only || named.Contains(Id(t.PublicKey.Blob))))
        {
            Add(token.PublicKey, null, "on the token");
        }

        var encrypted = new List<string>();
        int passphraseTries = PasswordPrompts(host);
        foreach (Identity file in files)
        {
            // A file that only names a token's key has nothing more to offer.
            bool held = file.PublicKey is { } key && (inAgent.Contains(Id(file.Certificate?.Blob ?? key.Blob))
                || (file.Key is null && !file.Encrypted && offered.Contains(Id(file.Certificate?.Blob ?? key.Blob))));
            if (!held)
            {
                if (file.Key is not null)
                {
                    Add(file.PublicKey!, null, file.Path);
                }
                else if (file.Encrypted)
                {
                    bool asked = false;
                    if (passphraseTries > 0 && prompts is not null && file.PublicKey is null)
                    {
                        // PEM shows no public key; without a .pub file ssh asks for the passphrase before offering it.
                        if (await OpenNowAsync(file.Path, prompts, passphraseTries, cancellationToken).ConfigureAwait(false) is { } opened)
                        {
                            SshPublicKey key2 = SshPublicKey.FromPublicKeyInfo(opened.PublicKey);
                            foreach (SshCertificate? offer in new[] { file.Certificate, null, file.Beside }.Distinct())
                            {
                                if (offered.Add(Id(offer?.Blob ?? key2.Blob)))
                                {
                                    result.Add(new SshPublicKeyCredential(opened, key2, offer));
                                    asked = true;
                                }
                            }

                            if (!asked)
                            {
                                (opened as IDisposable)?.Dispose();
                                asked = true;
                            }
                        }
                    }
                    else if (passphraseTries > 0 && prompts is not null)
                    {
                        foreach (SshCertificate? offer in new[] { file.Certificate, null, file.Beside }.Distinct())
                        {
                            if (Encrypted(file.Path, offer, prompts, passphraseTries) is { } credential
                                && offered.Add(Id(offer?.Blob ?? credential.PublicKey.Blob)))
                            {
                                result.Add(credential);
                                asked = true;
                            }
                        }
                    }

                    if (!asked)
                    {
                        encrypted.Add(file.Path);
                    }
                }

                if (file.Problem is { } problem)
                {
                    notes.Add(problem);
                }
            }

            if (!held && file.Certificate is { } own && !Add(own.PublicKey, own, file.Path))
            {
                notes.Add($"{file.Path} was not used: there is no private key for it.");
            }

            if (file.Beside is { } certificate)
            {
                Add(certificate.PublicKey, certificate, file.Path + "-cert.pub");
            }
        }

        // Keys that were read and are not offered, such as a second copy of one that is.
        foreach (object? unused in files.Select(f => f.Key).Concat(tokens.Select(t => t.SigningKey))
            .Where(k => !result.Exists(c => c.SigningKey == k)))
        {
            (unused as IDisposable)?.Dispose();
        }

        if (encrypted.Count > 0)
        {
            notes.Add($"Not used because they need a passphrase: {string.Join(", ", encrypted)}; add them to an ssh-agent, name an SSH_ASKPASS program (SSH_ASKPASS_REQUIRE=force), or open them yourself and pass them to SshConnection.ConnectAsync.");
        }

        return result;
    }

    private static string Id(ReadOnlyMemory<byte> blob) => Convert.ToBase64String(blob.Span);

    // ssh_config(5) PKCS11Provider: the library is used as written; ssh expands no tokens in it (observed against OpenSSH 10.6).
    private static async Task<List<SshPublicKeyCredential>> TokenKeysAsync(
        SshHostConfiguration host, CredentialNotes notes, SshPrompts? prompts, Pkcs11Credentials.Refusals refusals,
        CancellationToken cancellationToken)
    {
        if (host.GetValue("pkcs11provider") is not { } provider || provider == "none" || OperatingSystem.IsBrowser())
        {
            return [];
        }

        Pkcs11Pin? pin = null;
        if (prompts?.Pin is { } ask)
        {
            pin = new Pkcs11Pin(ask);
        }

        void Note(string note)
        {
            notes.Add(note);
            prompts?.Notice?.Invoke(note);
        }

        return await Pkcs11Credentials.LoadAsync(provider, pin, refusals, Note, strict: false, cancellationToken).ConfigureAwait(false);
    }

    private async Task<(List<AgentEntry> Entries, AgentSigningKey.Agent? Agent)> ListAgentAsync(
        SshHostConfiguration host, CredentialNotes notes, CancellationToken cancellationToken)
    {
        if (AgentSocket(host) is not { } socket || OperatingSystem.IsBrowser())
        {
            return ([], null);
        }

        var client = new SshAgentClient(new SshAgentOptions
        {
            SocketPath = socket,
            OperationTimeout = agentSignTimeout ?? TimeSpan.FromSeconds(60),
        });
        using var listing = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        listing.CancelAfter(agentListTimeout ?? TimeSpan.FromSeconds(10));
        try
        {
            IReadOnlyList<SshAgentIdentity> identities = await client.ListIdentitiesAsync(listing.Token).ConfigureAwait(false);
            return ([.. AgentSigningKey.Usable(identities)],
                new AgentSigningKey.Agent(client) { SignTimeout = agentSignTimeout ?? TimeSpan.FromSeconds(60) });
        }
        catch (AgentException ex)
        {
            notes.Add($"The ssh-agent was not used: {ex.Message}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            notes.Add($"The ssh-agent at {socket} did not answer in time and was not used.");
        }

        return ([], null);
    }

    private static List<(string Path, SshCertificate Certificate)> LoadCertificates(
        ImmutableArray<SshConfigValue<string>> files, CredentialNotes notes)
    {
        var result = new List<(string, SshCertificate)>();
        foreach (SshConfigValue<string> configured in files)
        {
            if (ReadSmallFile(configured.Value) is { } text && ParseUserCertificate(text) is { } certificate)
            {
                result.Add((configured.Value, certificate));
            }
            else
            {
                notes.Add($"{configured.Value} ({configured.Origin}) is not a user certificate that can be read.");
            }
        }

        return result;
    }

    // ssh_config(5) ForwardAgent: yes (the agent the login uses), a socket or $NAME. Observed: without an agent of its own ssh
    // forwards none, not even a named one.
    private string? ForwardedAgent(SshHostConfiguration host)
    {
        string value = host.GetValue("forwardagent") ?? "no";
        if (value == "no" || OperatingSystem.IsBrowser() || AgentSocket(host) is not { } own)
        {
            return null;
        }

        return value switch
        {
            "yes" => own,
            ['$', .. var name] => NonEmpty(variable(name)),
            _ => value,
        };
    }

    // ssh_config(5) IdentityAgent: a socket, none, SSH_AUTH_SOCK or $NAME; unset means SSH_AUTH_SOCK.
    private string? AgentSocket(SshHostConfiguration host)
    {
        string value = host.GetValue("identityagent") ?? "SSH_AUTH_SOCK";
        return value switch
        {
            "none" => null,
            "SSH_AUTH_SOCK" => NonEmpty(variable("SSH_AUTH_SOCK")),
            ['$', .. var name] => NonEmpty(variable(name)),
            _ => value,
        };
    }

    // An identity file: what could be read of it, and why it cannot sign by itself. Certificate is set when the file named is
    // itself one; Beside is the one in <file>-cert.pub.
    private sealed record Identity(
        string Path, SshPublicKey? PublicKey, SshCertificate? Certificate, SshCertificate? Beside, ISigningKey? Key, bool Encrypted,
        string? Problem);

    // A missing file is passed over, as ssh does, but may still name an agent key through its .pub file.
    private static List<Identity> LoadIdentities(ImmutableArray<SshConfigValue<string>> files, bool besideCertificates)
    {
        var result = new List<Identity>();
        foreach (SshConfigValue<string> identity in files)
        {
            string path = identity.Value;
            SshPublicKey? publicKey = null;
            SshCertificate? own = null;
            ISigningKey? signer = null;
            bool encrypted = false;
            string? problem = null;
            try
            {
                var file = new FileInfo(path);
                if (!file.Exists)
                {
                    problem = identity.Origin.Kind == SshConfigOriginKind.File ? $"{path} ({identity.Origin}) does not exist." : null;
                }
                else if (FileSize.Of(file) > MaxKeyFileBytes)
                {
                    problem = $"{path} is too large to be a key.";
                }
                else
                {
                    // Read once, as bytes that are wiped: a private key never goes into a string.
                    byte[] content = SshKeyFile.ReadAll(path);
                    try
                    {
                        // IdentityFile may name a public key, to pick that key out of the agent.
                        if (PublicText(content) is { } text)
                        {
                            own = ParseUserCertificate(text);
                            publicKey = own?.PublicKey ?? ParsePublicKey(text);
                            problem = publicKey is null ? $"{path} could not be used as a key." : null;
                        }
                        else if (IsOpenToOthers(path))
                        {
                            // ssh leaves out a private key that others can read or change.
                            problem = $"{path} was not used because others have access to it; chmod 600 it.";
                        }
                        else
                        {
                            using KeyFile parsed = KeyFile.Parse(content);
                            encrypted = parsed.IsEncrypted;
                            publicKey = parsed.PublicKey;
                            if (!encrypted)
                            {
                                signer = parsed.Open(default);
                                publicKey = SshPublicKey.FromPublicKeyInfo(signer.PublicKey);
                            }
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(content);
                    }
                }
            }
            catch (NotSupportedException ex)
            {
                problem = $"{path} could not be used as a key: {ex.Message}";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or CryptographicException
                or ArgumentException or SshParseException)
            {
                problem = $"{path} could not be used as a key.";
            }

            publicKey ??= ReadSmallFile(path + ".pub") is { } line ? ParsePublicKey(line) : null;
            SshCertificate? beside = besideCertificates && ReadSmallFile(path + "-cert.pub") is { } certificate
                ? ParseUserCertificate(certificate)
                : null;
            result.Add(new Identity(path, publicKey, own, beside, signer, encrypted, problem));
        }

        return result;
    }

    // The text of a file that holds no private key, or null. It may be in UTF-16, as a redirect in PowerShell writes it.
    private static string? PublicText(byte[] content)
    {
        Encoding encoding = content is [0xff, 0xfe, ..] ? Encoding.Unicode
            : content is [0xfe, 0xff, ..] ? Encoding.BigEndianUnicode : Encoding.UTF8;
        char[] text = encoding.GetChars(content);
        try
        {
            // A PuTTY file is a private key that never says "PRIVATE KEY"; as one, its error names the converter.
            return text.AsSpan().IndexOf("PRIVATE KEY") >= 0 || text.AsSpan().StartsWith("PuTTY-User-Key-File-") ? null
                : new string(text).TrimStart('\uFEFF');
        }
        finally
        {
            Array.Clear(text);
        }
    }

    private static KeyFile ReadKeyFile(string path)
    {
        byte[] content = SshKeyFile.ReadAll(path);
        try
        {
            return KeyFile.Parse(content);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    private static bool IsOpenToOthers(string path)
    {
        const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        return !OperatingSystem.IsWindows() && !OperatingSystem.IsBrowser() && (File.GetUnixFileMode(path) & Others) != 0;
    }

    private static string? ReadSmallFile(string path)
    {
        try
        {
            var file = new FileInfo(path);
            return file.Exists && FileSize.Of(file) <= MaxKeyFileBytes ? File.ReadAllText(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static SshCertificate? ParseUserCertificate(string text) => ParseCertificate(text, SshCertificateType.User);

    private static SshCertificate? ParseCertificate(string text, SshCertificateType type)
    {
        if (!text.Contains("-cert-v01@openssh.com", StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            SshCertificate certificate = SshCertificate.ParseLine(text.Trim());
            return certificate.CertificateType == type ? certificate : null;
        }
        catch (Exception ex) when (ex is SshParseException or FormatException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static SshPublicKey? ParsePublicKey(string text) =>
        SshPublicKey.TryParseAuthorizedKey(text.AsSpan().Trim().ToString(), out SshPublicKey? key) ? key : null;

    // For %l, %L and %C. Null makes a file that needs it an error.
    private static string? LocalHostName()
    {
        try
        {
            return OperatingSystem.IsBrowser() ? null : Dns.GetHostName();
        }
        catch (System.Net.Sockets.SocketException)
        {
            return null;
        }
    }

    // For Match localnetwork, which counts the loopback interface (observed against OpenSSH 10.6).
    private static ImmutableArray<IPAddress>? LocalAddresses()
    {
        try
        {
            return
            [
                .. NetworkInterface.GetAllNetworkInterfaces()
                    .Where(i => i.OperationalStatus is OperationalStatus.Up or OperationalStatus.Unknown)
                    .SelectMany(i => i.GetIPProperties().UnicastAddresses)
                    .Select(a => a.Address),
            ];
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    private static string? NonEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
