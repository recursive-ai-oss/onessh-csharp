using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Linq;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>What the library does with a keyword.</summary>
internal enum ConfigKeywordClass
{
    /// <summary>Resolved and reported for the client to act on.</summary>
    Applied,

    /// <summary>Read, kept in the settings, and otherwise ignored.</summary>
    Ignored,

    /// <summary>An error when it asks for something, because ignoring it would weaken what the file asks for.</summary>
    Refused,
}

/// <summary>Every keyword of ssh_config(5), and the older names ssh still accepts.</summary>
internal static class ConfigKeywords
{
    private const string Ignored = """
        addkeystoagent controlmaster controlpath controlpersist enableescapecommandline enablesshkeysign escapechar
        fingerprinthash ipqos kbdinteractivedevices loglevel logverbose nohostauthenticationforlocalhost syslogfacility tunnel tunneldevice verifyhostkeydns versionaddendum visualhostkey warnweakcrypto
        """;

    // Accepted by ssh with no effect, plus the GSSAPI key exchange keywords that some distributions add to their system file.
    private const string Obsolete = """
        protocol cipher rhostsauthentication rhostsrsaauthentication rsaauthentication userrsh useprivilegedport fallbacktorsh
        compressionlevel globalknownhostsfile2 userknownhostsfile2 kerberosauthentication afstokenpassing useroaming
        gssapikeyexchange gssapiclientidentity gssapiserveridentity gssapitrustdns gssapirenewalforcesrekey gssapikexalgorithms
        """;

    private const string Refused = """
        proxyusefdpass refuseconnection
        """;

    private const string Applied = """
        addressfamily batchmode bindaddress bindinterface canonicaldomains canonicalizefallbacklocal canonicalizehostname
        canonicalizemaxdots canonicalizepermittedcnames casignaturealgorithms certificatefile channeltimeout checkhostip
        ciphers clearallforwardings forkafterauthentication knownhostscommand localcommand permitlocalcommand
        compression connectionattempts connecttimeout dynamicforward exitonforwardfailure forwardagent forwardx11
        forwardx11timeout forwardx11trusted gatewayports globalknownhostsfile gssapiauthentication gssapidelegatecredentials
        hashknownhosts host hostbasedacceptedalgorithms hostbasedauthentication hostkeyalgorithms hostkeyalias hostname
        identitiesonly identityagent identityfile ignoreunknown include kbdinteractiveauthentication kexalgorithms localforward
        macs match numberofpasswordprompts obscurekeystroketiming passwordauthentication permitremoteopen pkcs11provider port preferredauthentications
        proxycommand proxyjump pubkeyacceptedalgorithms pubkeyauthentication rekeylimit remotecommand remoteforward requesttty requiredrsasize revokedhostkeys
        securitykeyprovider sendenv serveralivecountmax serveraliveinterval sessiontype setenv stdinnull streamlocalbindmask
        streamlocalbindunlink stricthostkeychecking tag tcpkeepalive updatehostkeys user userknownhostsfile xauthlocation
        """;

    public static readonly FrozenDictionary<string, ConfigKeywordClass> All = Classify();

    private static readonly FrozenDictionary<string, string> Aliases = new Dictionary<string, string>
    {
        ["keepalive"] = "tcpkeepalive",
        ["challengeresponseauthentication"] = "kbdinteractiveauthentication",
        ["skeyauthentication"] = "kbdinteractiveauthentication",
        ["tisauthentication"] = "kbdinteractiveauthentication",
        ["dsaauthentication"] = "pubkeyauthentication",
        ["smartcarddevice"] = "pkcs11provider",
        ["identityfile2"] = "identityfile",
        ["pubkeyacceptedkeytypes"] = "pubkeyacceptedalgorithms",
        ["hostbasedkeytypes"] = "hostbasedacceptedalgorithms",
    }.ToFrozenDictionary();

    // The values ssh -G reports when nothing is set, for the keywords whose default does not depend on the host or the user.
    private static readonly FrozenDictionary<string, string> Defaults = """
        addressfamily any
        batchmode no
        canonicaldomains none
        channeltimeout none
        canonicalizefallbacklocal yes
        canonicalizehostname no
        canonicalizemaxdots 1
        canonicalizepermittedcnames none
        checkhostip no
        forkafterauthentication no
        permitlocalcommand no
        clearallforwardings no
        compression no
        connectionattempts 1
        exitonforwardfailure no
        forwardagent no
        forwardx11 no
        forwardx11timeout 1200
        forwardx11trusted no
        gatewayports no
        gssapiauthentication no
        gssapidelegatecredentials no
        hashknownhosts no
        hostbasedauthentication no
        identitiesonly no
        kbdinteractiveauthentication yes
        numberofpasswordprompts 3
        obscurekeystroketiming yes
        passwordauthentication yes
        permitremoteopen any
        preferredauthentications gssapi-with-mic,hostbased,publickey,keyboard-interactive,password
        pubkeyauthentication yes
        requesttty auto
        serveralivecountmax 3
        serveraliveinterval 0
        sessiontype default
        stdinnull no
        streamlocalbindmask 0177
        streamlocalbindunlink no
        stricthostkeychecking ask
        tcpkeepalive yes
        updatehostkeys yes
        xauthlocation /usr/bin/xauth
        """.Split('\n', StringSplitOptions.TrimEntries).ToFrozenDictionary(l => l[..l.IndexOf(' ', StringComparison.Ordinal)], l => l[(l.IndexOf(' ', StringComparison.Ordinal) + 1)..]);

    public static string Canonical(string keyword) => Aliases.GetValueOrDefault(keyword, keyword);

    public static ImmutableArray<string> DefaultValues(string keyword) =>
        Defaults.TryGetValue(keyword, out string? value) ? [value] : [];

    /// <summary>Keywords whose argument is the rest of the line, quotes and <c>#</c> included.</summary>
    public static bool TakesRestOfLine(string keyword) =>
        keyword is "proxycommand" or "proxyjump" or "remotecommand" or "localcommand" or "knownhostscommand";

    private static FrozenDictionary<string, ConfigKeywordClass> Classify()
    {
        IEnumerable<KeyValuePair<string, ConfigKeywordClass>> Words(string list, ConfigKeywordClass kind) =>
            list.Split([' ', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Select(w => KeyValuePair.Create(w, kind));
        return Words(Applied, ConfigKeywordClass.Applied)
            .Concat(Words(Ignored, ConfigKeywordClass.Ignored))
            .Concat(Words(Obsolete, ConfigKeywordClass.Ignored))
            .Concat(Words(Refused, ConfigKeywordClass.Refused))
            .ToFrozenDictionary();
    }

    /// <summary>Checks and normalizes the arguments of a keyword that has no structure of its own.</summary>
    /// <exception cref="FormatException">The arguments are wrong.</exception>
    public static ImmutableArray<string> Normalize(string keyword, IReadOnlyList<string> args) => keyword switch
    {
        "batchmode" or "canonicalizefallbacklocal" or "checkhostip" or "clearallforwardings" or "enableescapecommandline"
            or "enablesshkeysign" or "exitonforwardfailure" or "forkafterauthentication" or "forwardx11" or "forwardx11trusted"
            or "gatewayports" or "hashknownhosts" or "hostbasedauthentication" or "identitiesonly" or "kbdinteractiveauthentication"
            or "nohostauthenticationforlocalhost" or "passwordauthentication" or "permitlocalcommand" or "proxyusefdpass"
            or "stdinnull" or "streamlocalbindunlink" or "visualhostkey" => [ConfigValues.Flag(args)],
        "compression" => [ConfigValues.Choice(args, "yes", "no")],
        "canonicalizehostname" => [ConfigValues.Flag(args, "always")],
        "gssapiauthentication" or "gssapidelegatecredentials" => [ConfigValues.Flag(args)],
        "pubkeyauthentication" => [ConfigValues.Flag(args, "unbound", "host-bound")],
        "requesttty" => [ConfigValues.Flag(args, "force", "auto")],
        "sessiontype" => [ConfigValues.Choice(args, "none", "subsystem", "default")],
        "stricthostkeychecking" => [ConfigValues.Flag(args, "ask", "accept-new", "off=no")],
        "tcpkeepalive" => [ConfigValues.Flag(args, "all", "transport=yes")],
        "updatehostkeys" => [ConfigValues.Flag(args, "ask")],
        "addressfamily" => [ConfigValues.Choice(args, "any", "inet", "inet6")],
        "connectionattempts" => [ConfigValues.Number(args, 1)],
        "numberofpasswordprompts" or "serveralivecountmax" or "requiredrsasize" => [ConfigValues.Number(args, 0)],
        "connecttimeout" => ConfigValues.Lower(args) == "none" ? ["none"] : [ConfigValues.Seconds(args)],
        "forwardx11timeout" or "serveraliveinterval" => [ConfigValues.Seconds(args)],
        "rekeylimit" => ConfigValues.RekeyLimit(args),
        "port" => [ConfigValues.Port(ConfigValues.One(args)).ToString(System.Globalization.CultureInfo.InvariantCulture)],
        "streamlocalbindmask" => [Mask(ConfigValues.One(args))],
        "globalknownhostsfile" or "userknownhostsfile" => Files(args),
        "permitremoteopen" => ConfigValues.PermitRemoteOpen(args),
        "obscurekeystroketiming" => [KeystrokeTiming(ConfigValues.One(args))],
        "revokedhostkeys" => Some(args, many: true),
        "canonicalizemaxdots" => [ConfigValues.Number(args, 0)],
        "canonicaldomains" => ConfigValues.CanonicalDomains(args),
        "canonicalizepermittedcnames" => ConfigValues.PermittedCnames(args),
        "channeltimeout" => ConfigValues.ChannelTimeouts(args),
        "knownhostscommand" => [ConfigValues.One(args)],
        _ => All[keyword] == ConfigKeywordClass.Ignored ? Some(args, many: true) : [ConfigValues.One(args)],
    };

    private static ImmutableArray<string> Some(IReadOnlyList<string> args, bool many) =>
        !many ? [ConfigValues.One(args)] : args.Count > 0 ? [.. args] : throw new FormatException("an argument is missing");

    // ssh -G reports an interval as the bare number.
    private static string KeystrokeTiming(string text) => text switch
    {
        "yes" or "true" => "yes",
        "no" or "false" => "no",
        _ when text.StartsWith("interval:", StringComparison.Ordinal)
            && int.TryParse(text.AsSpan(9), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int interval)
            && interval is >= 1 and <= 1000 => interval.ToString(System.Globalization.CultureInfo.InvariantCulture),
        _ => throw new FormatException($"\"{text}\" is not yes, no or interval: and 1 to 1000 milliseconds"),
    };

    private static string Mask(string text) =>
        text.Length <= 5 && text.All(static c => c is >= '0' and <= '7') && Convert.ToInt32(text, 8) <= 0x1FF
            ? "0" + Convert.ToString(Convert.ToInt32(text, 8), 8)
            : throw new FormatException($"\"{text}\" is not an octal mask");

    private static ImmutableArray<string> Files(IReadOnlyList<string> args)
    {
        if (args.Count == 0 || args.Any(static a => a.Length == 0))
        {
            throw new FormatException("an argument is missing");
        }

        return args.Count > 1 && args.Contains("none")
            ? throw new FormatException("\"none\" must be alone")
            : [.. args];
    }
}
