using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>Peers set up with the algorithm sets of old network devices. The defaults must fail with an error that names the opt-in,
/// and the opt-in, applied exactly as the error writes it, must connect.</summary>
internal static partial class Devices
{
    private sealed record Profile(string Name, string[] Options, string HostKey = "ed25519", string Key = "client_ed25519");

    private static readonly Profile KexSha1 = new("sha1-key-exchange", ["KexAlgorithms=diffie-hellman-group14-sha1,diffie-hellman-group1-sha1"]);
    private static readonly Profile Cbc = new("cbc-only", ["Ciphers=aes128-cbc,3des-cbc"]);
    private static readonly Profile Sha1Mac = new("hmac-sha1-only", ["Ciphers=aes128-ctr", "MACs=hmac-sha1"]);
    private static readonly Profile SshRsa = new("ssh-rsa-only", ["HostKeyAlgorithms=ssh-rsa"], "rsa");

    // Everything at once, RSA login included. Dropbear stands for ssh-rsa host keys: sshd 7.4 offers rsa-sha2 even when told not to.
    private static readonly Profile AllOld = new("all-old",
        ["KexAlgorithms=diffie-hellman-group14-sha1,diffie-hellman-group1-sha1", "Ciphers=aes128-cbc,3des-cbc", "MACs=hmac-sha1",
            "HostKeyAlgorithms=ssh-rsa", "PubkeyAcceptedKeyTypes=ssh-rsa"],
        "rsa", "client_rsa");

    // Host key and login both DSA.
    private static readonly Profile DsaOnly = new("ssh-dss-only", ["HostKeyAlgorithms=ssh-dss", "PubkeyAcceptedKeyTypes=ssh-dss"], "dsa", "client_dsa");

    private static Profile[] Of(Peer peer, string direction) => peer.Name switch
    {
        "openssh-7.4p1" => [KexSha1, Cbc, Sha1Mac, AllOld, DsaOnly],
        // Its algorithms are fixed when it is built: only the host key can be chosen.
        "dropbear-2019.78" when direction == "client" => [SshRsa with { Options = [], Key = "client_rsa" }, new("ssh-dss-only", [], "dsa")],
        _ => [],
    };

    public static IEnumerable<Row> Rows(Peer peer, string direction) => Of(peer, direction).Select(p => new Row(peer, direction, "device", p.Name));

    public static Task RunAsync(Row row, Lab lab, string work, CancellationToken cancellationToken)
    {
        Profile profile = Of(row.Peer, row.Direction).Single(p => p.Name == row.Name);
        return row.Direction == "client" ? ClientAsync(row.Peer, profile, lab, work, cancellationToken)
            : ServerAsync(row.Peer, profile, lab, work, cancellationToken);
    }

    private static void Require(bool condition, string otherwise)
    {
        if (!condition)
        {
            throw new RowFailedException(otherwise);
        }
    }

    [GeneratedRegex("""Algorithms = (?<from>SshAlgorithms\.Default\(SshRole\.(Client|Server)\)|settings\.Algorithms)\.Add\((?<names>[^)]*)\)""")]
    private static partial Regex Instruction();

    [GeneratedRegex("write (?<lines>.*) in ssh_config")]
    private static partial Regex ConfigAdvice();

    [GeneratedRegex("\"(?<text>[^\"]*)\"")]
    private static partial Regex Quoted();

    // Does to the preferences what the error says, and nothing more.
    private static SshAlgorithmPreferences Apply(string error, SshAlgorithmPreferences current, SshRole role)
    {
        Match match = Instruction().Match(error);
        Require(match.Success, "the error names no opt-in: " + error);
        SshAlgorithmPreferences from = match.Groups["from"].Value.StartsWith("settings", StringComparison.Ordinal) ? current : SshAlgorithms.Default(role);
        return from.Add([.. Quoted().Matches(match.Groups["names"].Value).Select(m => m.Groups["text"].Value)]);
    }

    private static async Task ClientAsync(Peer peer, Profile profile, Lab lab, string work, CancellationToken cancellationToken)
    {
        MakeDsaKeys(peer, profile, lab);

        int port = Net.FreePort();
        var job = new ServerJob { Work = work, Lab = lab, Port = port, HostKeys = [profile.HostKey], Extra = profile.Options, AuthorizedKeys = AuthorizedKeys(profile, lab, work) };
        Command command = peer.Server(job);
        command.Directory = work;
        await using Child server = Child.Start(command);
        await Net.WaitAsync(() => Net.IsListening(port), server, "the peer's server", cancellationToken).ConfigureAwait(false);

        var settings = new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = port,
            UserName = lab.User,
            Credentials = [SshCredential.Key(SshKeyFile.Read(File.ReadAllBytes(lab.KeyPath(profile.Key))))],
            HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(lab.Fingerprint("host_" + profile.HostKey)),
        };

        // Once for each way the error offers: the property, then the ssh_config lines. Each is followed on its own.
        SshAlgorithmPreferences algorithms = settings.Algorithms;
        await FollowAsync(() => RunCommandAsync(settings with { Algorithms = algorithms }, cancellationToken), e =>
        {
            algorithms = Apply(e.Message, algorithms, SshRole.Client);
            return Task.CompletedTask;
        }).ConfigureAwait(false);

        var lines = new List<string>();
        string file = Path.Combine(work, "ssh_config");
        algorithms = settings.Algorithms;
        await FollowAsync(() => RunCommandAsync(settings with { Algorithms = algorithms }, cancellationToken), async e =>
        {
            Match advice = ConfigAdvice().Match(e.Message);
            Require(advice.Success, "the error names no ssh_config line: " + e.Message);
            lines.AddRange(Quoted().Matches(advice.Groups["lines"].Value).Select(m => m.Groups["text"].Value));
            File.WriteAllLines(file, lines);
            SshHostConfiguration host = await SshConfig.ResolveAsync(new SshConfigRequest
            {
                Host = "127.0.0.1",
                Files = [new SshConfigFile(file) { CheckPermissions = false }],
                LocalUserName = lab.User,
                HomeDirectory = work,
            }, cancellationToken).ConfigureAwait(false);
            algorithms = host.Algorithms;
        }).ConfigureAwait(false);
    }

    // The first attempt, with the defaults, must fail; each error is then done as it says, until the command runs.
    private static async Task FollowAsync(Func<Task> attempt, Func<SshException, Task> follow)
    {
        for (int round = 0; ; round++)
        {
            try
            {
                await attempt().ConfigureAwait(false);
                Require(round > 0, "connected with the default algorithms");
                return;
            }
            catch (SshException e) when (e is SshNegotiationException or SshAuthenticationException && round < 3)
            {
                await follow(e).ConfigureAwait(false);
            }
        }
    }

    private static void MakeDsaKeys(Peer peer, Profile profile, Lab lab)
    {
        if (profile.HostKey == "dsa")
        {
            peer.MakeDsaKey(lab, "host_dsa");
        }

        if (profile.Key == "client_dsa")
        {
            peer.MakeDsaKey(lab, "client_dsa");
        }
    }

    // The lab's authorized_keys does not list the DSA key, which only some peers can make.
    private static string AuthorizedKeys(Profile profile, Lab lab, string work)
    {
        if (profile.Key != "client_dsa")
        {
            return lab.AuthorizedKeys;
        }

        string path = lab.CopyAuthorizedKeys(work);
        File.AppendAllText(path, lab.PublicLine(profile.Key) + "\n");
        return path;
    }

    private static async Task RunCommandAsync(SshClientSettings settings, CancellationToken cancellationToken)
    {
        await using SshConnection connection = await SshConnection.ConnectAsync(settings, cancellationToken).ConfigureAwait(false);
        SshResult result = await connection.RunAsync("echo device", cancellationToken: cancellationToken).ConfigureAwait(false);
        Require(result.ExitStatus == 0, "the command failed");
    }

    private static async Task ServerAsync(Peer peer, Profile profile, Lab lab, string work, CancellationToken cancellationToken)
    {
        MakeDsaKeys(peer, profile, lab);
        string hostKey = profile.HostKey == "dsa" ? "dsa" : "rsa";
        string authorizedKeys = AuthorizedKeys(profile, lab, work);

        var audit = new Audit();
        var settings = new SshServerSettings
        {
            HostKeys = [new SshHostKey(SshKeyFile.Read(File.ReadAllBytes(lab.KeyPath("host_" + hostKey))))],
            Authenticator = SshAuthenticators.AuthorizedKeys(authorizedKeys),
            Policy = new SshSessionPolicy { AllowExec = true },
            Exec = static (_, _) => Task.FromResult(7),
            Audit = audit,
        };

        for (int round = 0; round <= 3; round++)
        {
            await using SshServerListener listener = await SshServer.ListenAsync(new IPEndPoint(IPAddress.Loopback, 0), settings, cancellationToken).ConfigureAwait(false);

            // The known_hosts file names the port, which is new each time.
            File.Delete(Path.Combine(work, "known_hosts"));
            Command command = peer.Client(new ClientJob
            {
                Work = work,
                Lab = lab,
                Port = listener.LocalEndPoint.Port,
                Operation = "exec",
                Arguments = ["true"],
                Key = profile.Key,
                HostKey = hostKey,
                Extra = profile.Options,
            });
            command.Directory = work;
            await using Child client = Child.Start(command);
            Output output = await client.FinishAsync([], cancellationToken).ConfigureAwait(false);
            if (output.Code == 7)
            {
                Require(round > 0, "connected with the default algorithms");
                return;
            }

            // What the operator of our server reads.
            string? said = null;
            for (int i = 0; i < 100 && said is null; i++)
            {
                said = audit.Events.Select(e => e switch
                {
                    SshRefusalAudit r => r.Reason,
                    SshAuthenticationAudit a => a.Refusal,
                    _ => null,
                }).FirstOrDefault(r => r is not null && Instruction().IsMatch(r));
                await Task.Delay(20, cancellationToken).ConfigureAwait(false);
            }

            Require(said is not null, "our server's audit names no opt-in: " + output.Summary);
            settings = settings with { Algorithms = Apply(said!, settings.Algorithms, SshRole.Server) };
            audit.Events.Clear();
        }

        throw new RowFailedException("still refused after three opt-ins");
    }
}
