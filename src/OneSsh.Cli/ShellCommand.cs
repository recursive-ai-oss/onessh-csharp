using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Cli;

/// <summary><c>onessh [options] destination [command]</c>.</summary>
internal static class ShellCommand
{
    private enum Tty
    {
        Auto,
        No,
        Yes,
        Force,
    }

    public static async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        var options = new List<string>();
        var command = new List<string>();
        string? destination = null;
        string? file = null;
        int before = 0;
        Tty tty = Tty.Auto;
        bool noSession = false;
        bool? agent = null;
        char? x11 = null;

        var reader = new ArgumentReader(args, flags: "ANTXYatvx", valued: "DFIiJLlopR");
        while (reader.TryRead(out Argument argument))
        {
            switch (argument.Letter)
            {
                case null when destination is null:
                    destination = argument.Value;
                    before = options.Count;
                    break;
                case null:
                    // The command starts at the second operand; what follows it is its own, dashes and all.
                    command.Add(argument.Value!);
                    command.AddRange(reader.Rest);
                    reader = new ArgumentReader([], "", "");
                    break;
                case 'D' or 'L' or 'R':
                    options.Add(OptionLines.Forward(argument.Letter.Value, argument.Value!));
                    break;
                case 'F':
                    file = argument.Value;
                    break;
                case 'I':
                    options.Add("PKCS11Provider " + OptionLines.Quote(argument.Value!));
                    break;
                case 'X' or 'Y' or 'x':
                    x11 = argument.Letter;
                    break;
                case 'i':
                    options.Add(OptionLines.Identity(argument.Value!));
                    break;
                case 'J':
                    options.Add("ProxyJump " + argument.Value);
                    break;
                case 'l':
                    options.Add("User " + OptionLines.Quote(argument.Value!));
                    break;
                case 'o':
                    options.Add(argument.Value!);
                    break;
                case 'p':
                    options.Add("Port " + OptionLines.Port(argument.Value!));
                    break;
                case 'A':
                    agent = true;
                    break;
                case 'a':
                    agent = false;
                    break;
                case 'N':
                    noSession = true;
                    break;
                case 'T':
                    tty = Tty.No;
                    break;
                case 't':
                    tty = tty is Tty.Yes or Tty.Force ? Tty.Force : Tty.Yes;
                    break;
                case 'v':
                    Report.Verbose = true;
                    break;
            }
        }

        if (destination is null)
        {
            throw new UsageException("No destination is named.");
        }

        if (noSession && command.Count > 0)
        {
            throw new UsageException("-N runs no command.");
        }

        // As with ssh, -A and -a win over the configuration wherever they stand. The first option wins here, so it goes first.
        if (agent is not null)
        {
            options.Insert(0, "ForwardAgent no");
            before++;
        }

        if (x11 == 'X')
        {
            Report.Warning("restricted X11 forwarding (-X) is not offered, so no display is lent; -Y lends it in full.");
        }

        SshX11Forwarding? display = x11 == 'Y' ? SshX11Forwarding.TrustedFromEnvironment() : null;
        if (x11 == 'Y' && display is null)
        {
            Report.Warning("there is no display to lend: DISPLAY is not set or does not name one.");
        }

        string? line = command.Count > 0 ? string.Join(' ', command) : null;
        string? subsystem = null;
        bool readsInput = true;
        var request = new SshConfiguredRequest
        {
            Destination = destination,
            ConfigurationFile = file,
            Options = [.. options],
            OptionsBeforeDestination = before,
            Command = line,
            SessionType = noSession ? SshConfigSessionType.None : null,
            Prompts = UserPrompts.Create(),
            AppliesSessionSettings = true,
        };

        // ssh takes the agent it forwards from the environment.
        string? agentSocket = agent == true && Environment.GetEnvironmentVariable("SSH_AUTH_SOCK") is { Length: > 0 } socket
            ? socket
            : null;
        await using SshConnection connection = await ConnectAsync(
            request,
            async (client, connected) =>
            {
                // ssh(1): the command line's flags win over RequestTTY; RemoteCommand and a command cannot both be given.
                SshHostConfiguration host = client.Configuration;
                string session = host.GetValue("sessiontype")!;
                noSession |= session == "none";
                if (!noSession && session == "subsystem")
                {
                    subsystem = line ?? throw new UsageException("You must specify a subsystem to invoke.");
                }

                // There is no going to the background without fork; what is left of -f is that no input is read.
                bool background = host.GetValue("forkafterauthentication") == "yes";
                readsInput = !background && host.GetValue("stdinnull") != "yes";
                if (background)
                {
                    Report.Warning("ForkAfterAuthentication: onessh cannot go to the background and stays where it was started, reading no input.");
                }

                if (!noSession && host.GetValue("remotecommand") is { } remote && !remote.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    line = line is null ? remote : throw new UsageException("Cannot execute command-line and remote command.");
                }

                if (tty == Tty.Auto)
                {
                    tty = host.GetValue("requesttty") switch
                    {
                        "no" => Tty.No,
                        "yes" => Tty.Yes,
                        "force" => Tty.Force,
                        _ => Tty.Auto,
                    };
                }

                await client.StartForwardingsAsync(connected, Report.Warning).ConfigureAwait(false);
                await client.RunLocalCommandAsync().ConfigureAwait(false);
            },
            settings =>
            {
                settings = agent is null ? settings : settings with { ForwardAgentSocket = agentSocket };

                // As -A and -a, the flags win over the configuration.
                return x11 is null ? settings : settings with { X11 = display };
            }).ConfigureAwait(false);
        if (noSession)
        {
            await connection.Completion.ConfigureAwait(false);
            Report.Error("The connection was closed.");
            return Program.Failed;
        }

        using var console = SshConsole.Open();
        console.ReadsInput = readsInput;
        int status;
        if (subsystem is not null)
        {
            status = await connection.RunSubsystemOnConsoleAsync(console, subsystem).ConfigureAwait(false);
        }
        else
        {
            PtyRequest? terminal = Terminal(console, tty, line is null);
            status = await connection.RunOnConsoleAsync(console, line is null ? null : new SshCommand(line), terminal)
                .ConfigureAwait(false);
        }

        Report.Debug($"exit status {status}");
        return status;
    }

    /// <summary>Resolves and connects; <paramref name="then"/> runs while what was resolved is still at hand.</summary>
    public static async Task<SshConnection> ConnectAsync(
        SshConfiguredRequest request, Func<SshConfiguredClient, SshConnection, Task>? then = null,
        Func<SshClientSettings, SshClientSettings>? adjust = null)
    {
        using SshConfiguredClient client = await SshConfiguredClient.LoadAsync(request).ConfigureAwait(false);
        Describe(client);
        SshClientSettings settings = WithBanners(client.Settings, BannersWanted(client.Configuration));
        SshConnection connection = await SshConnection.ConnectAsync(adjust?.Invoke(settings) ?? settings).ConfigureAwait(false);
        try
        {
            Report.Debug($"connected and authenticated to {client.Settings.Host} port {client.Settings.Port}");
            if (then is not null)
            {
                await then(client, connection).ConfigureAwait(false);
            }

            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // ssh shows banners unless LogLevel quiets it.
    private static bool BannersWanted(SshHostConfiguration host) =>
        host.GetValue("loglevel")?.ToUpperInvariant() is not ("QUIET" or "FATAL" or "ERROR");

    private static SshClientSettings WithBanners(SshClientSettings settings, bool wanted) => wanted
        ? settings with
        {
            OnBanner = ShowBanner,
            JumpHosts = [.. settings.JumpHosts.Select(j => WithBanners(j, wanted))],
        }
        : settings;

    private static void ShowBanner(string text) => Report.Banner(text);

    private static void Describe(SshConfiguredClient client)
    {
        if (!Report.Verbose)
        {
            return;
        }

        SshHostConfiguration host = client.Configuration;
        Report.Debug($"host {host.HostName.Value} port {host.Port.Value} user {host.UserName.Value}");
        foreach (SshConfigJump jump in host.ProxyJump)
        {
            Report.Debug($"through {jump.Host}");
        }

        if (host.ProxyCommand is { } proxy)
        {
            Report.Debug($"proxy command: {proxy.Value}");
        }

        foreach (SshPublicKeyCredential key in client.Settings.Credentials.OfType<SshPublicKeyCredential>())
        {
            Report.Debug($"will offer {key.PublicKey.TypeName} {key.PublicKey.Fingerprint}");
        }

        if (client.CredentialNotes is { } notes)
        {
            Report.Debug(notes);
        }
    }

    // ssh(1) -t and -T: a shell gets a terminal when standard input is one, a command only when asked; -tt asks even without one.
    private static PtyRequest? Terminal(SshConsole console, Tty tty, bool shell)
    {
        bool wanted = tty is Tty.Force || (console.IsInputTerminal && (tty is Tty.Yes || (tty is Tty.Auto && shell)));
        if (!wanted)
        {
            if (tty is Tty.Yes)
            {
                Report.Note("Pseudo-terminal will not be allocated because stdin is not a terminal.");
            }

            return null;
        }

        return console.CreatePtyRequest()
            ?? new PtyRequest(Environment.GetEnvironmentVariable("TERM") ?? "", 80, 24, 0, 0, ImmutableArray<byte>.Empty.AsMemory());
    }
}
