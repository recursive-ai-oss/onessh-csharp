using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>What to ask the user while connecting with <see cref="SshConfiguredClient"/>. Everything handed to these callbacks
/// that came from the server (keyboard-interactive names, instructions and prompts) is untrusted text: strip control characters
/// before showing it on a terminal.</summary>
/// <remarks>A callback must return its task at once: until it does, the connect call cannot end, neither at
/// <see cref="SshLimits.AuthenticationTimeout"/> nor on cancellation. Do a blocking read, such as <c>Console.ReadLine</c>, with
/// <c>Task.Run</c>.
/// </remarks>
public sealed record SshPrompts
{
    /// <summary>Whether to trust a host key that is not on file, asked only under <c>StrictHostKeyChecking ask</c> (the default).
    /// True records the key in the first user <c>known_hosts</c> file. A changed or revoked key is never asked about.</summary>
    public required Func<SshHostKeyContext, CancellationToken, ValueTask<bool>> ConfirmHostKey { get; init; }

    /// <summary>The passphrase of the key file at the given path, asked once the server has accepted the key (before that for an
    /// encrypted PEM file without a <c>.pub</c> beside it), at most <c>NumberOfPasswordPrompts</c>
    /// times (default three). Null passes the key over. The array is cleared after use.</summary>
    public required Func<string, CancellationToken, ValueTask<char[]?>> Passphrase { get; init; }

    /// <summary>The PIN of the PKCS #11 token with the given label; the flag says that one more wrong PIN locks it. Asked once the
    /// server has accepted a key, where the token shows its keys without it, and never again after a wrong one. Null passes the
    /// token over. The array is cleared after use. Default null: tokens that need a PIN are not used.</summary>
    public Func<string, bool, CancellationToken, ValueTask<char[]?>>? Pin { get; init; }

    /// <summary>Told what went wrong with an answer or a key that the login then goes on without, such as a refused PIN. The text
    /// may hold names from files and tokens. Default null.</summary>
    public Action<string>? Notice { get; init; }

    /// <summary>Answers from the program <c>SSH_ASKPASS</c> names, when <c>ssh</c> would run it: <c>SSH_ASKPASS_REQUIRE</c> is
    /// <c>force</c>, or there is a display (<c>DISPLAY</c> or <c>WAYLAND_DISPLAY</c>) and either no terminal or
    /// <c>SSH_ASKPASS_REQUIRE=prefer</c>. Null otherwise. An unknown host key is accepted only if the program prints <c>yes</c> or
    /// the key's fingerprint.</summary>
    /// <param name="notice">Told when the program cannot be run; it becomes <see cref="Notice"/>.</param>
    public static SshPrompts? FromAskPass(Action<string>? notice = null) =>
        AskPass.Prompts(Environment.GetEnvironmentVariable, SshEnvironment.HasTerminal, notice);

    /// <summary>The password of a user on a host, as UTF-8. The array is cleared after use.</summary>
    public required Func<string, string, CancellationToken, ValueTask<byte[]>> Password { get; init; }

    /// <summary>Answers to a keyboard-interactive request: the user, the host, then the server's name, instruction and prompts.
    /// One answer for each prompt.</summary>
    public required Func<string, string, string, string, IReadOnlyList<SshPrompt>, CancellationToken, ValueTask<IReadOnlyList<byte[]>>>
        KeyboardInteractive
    { get; init; }
}

/// <summary>What <see cref="SshConfiguredClient.LoadAsync(SshConfiguredRequest, CancellationToken)"/> resolves.</summary>
public sealed record SshConfiguredRequest
{
    /// <summary><c>[user@]host</c> or <c>ssh://[user@]host[:port]</c>.</summary>
    public required string Destination { get; init; }

    /// <summary>A configuration file to read instead of the user's and the system's, as <c>ssh -F</c>; it must exist.
    /// <c>none</c> reads no file. Null, the default, reads the two usual ones. Jump hosts are resolved from the same.</summary>
    public string? ConfigurationFile { get; init; }

    /// <summary>Lines that apply before the files, as <c>ssh -o</c> (<see cref="SshConfigRequest.Options"/>). They apply to the
    /// destination, not to its jump hosts.</summary>
    public ImmutableArray<string> Options { get; init; } = [];

    /// <summary>How many of <see cref="Options"/> were given before the destination. A user or port in
    /// <see cref="Destination"/> wins over the options after it and loses to those before it, as on the command line of
    /// <c>ssh</c>. Default 0: the destination wins.</summary>
    public int OptionsBeforeDestination { get; init; }

    /// <summary>The command that will be run, for <c>Match command</c>. Null for a shell.</summary>
    public string? Command { get; init; }

    /// <summary>The kind of session that will be asked for, for <c>Match sessiontype</c>. Null derives it from
    /// <see cref="Command"/>.</summary>
    public SshConfigSessionType? SessionType { get; init; }

    /// <summary>The connection only carries, to copy files: the configuration's forwardings and session settings are left
    /// alone, as <c>scp</c> does. Default false.</summary>
    public bool CarriesOnly { get; init; }

    /// <summary>The caller applies the configuration's <c>RemoteCommand</c>, <c>RequestTTY</c>, <c>SessionType</c> and
    /// <c>StdinNull</c> itself, reading them from <see cref="SshConfiguredClient.Configuration"/>, and calls
    /// <see cref="SshConfiguredClient.RunLocalCommandAsync"/>. Default false: a <c>LocalCommand</c> that
    /// <c>PermitLocalCommand</c> allows is an error, and <see cref="SshConnection.ShellAsync(CancellationToken)"/> applies the others.</summary>
    public bool AppliesSessionSettings { get; init; }

    /// <summary>Whom to ask. Null, the default, never asks: an unknown host key, an encrypted key and a password-only server
    /// are errors. <c>BatchMode yes</c> has the same effect.</summary>
    public SshPrompts? Prompts { get; init; }
}

/// <summary>A destination resolved as <c>ssh</c> resolves it: configuration files and options, <c>known_hosts</c>, identity
/// files, the ssh-agent and jump hosts. It is what <see cref="Ssh.ConnectAsync(string, CancellationToken)"/> does, in steps, for
/// a program with a command line or a user to ask.</summary>
/// <remarks>It reads the user's ssh files and environment (<c>HOME</c>, <c>SSH_AUTH_SOCK</c>). Dispose it once connected, or
/// later: it holds the private keys.</remarks>
public sealed class SshConfiguredClient : IDisposable
{
    private readonly List<SshPublicKeyCredential> _keys;

    private SshConfiguredClient(SshHostConfiguration configuration, SshClientSettings settings, List<SshPublicKeyCredential> keys)
    {
        Configuration = configuration;
        Settings = settings;
        _keys = keys;
    }

    private string? Shell { get; init; }

    /// <summary>What the files and options say about the destination.</summary>
    public SshHostConfiguration Configuration { get; }

    /// <summary>The settings to connect with, <see cref="SshClientSettings.JumpHosts"/> included.</summary>
    public SshClientSettings Settings { get; }

    /// <summary>Why a key or the agent was left out, to show when authentication fails; null when nothing was.</summary>
    public string? CredentialNotes => Settings.CredentialNotes;

    /// <summary>Resolves a destination. Nothing is connected to yet.</summary>
    /// <param name="request">What to resolve.</param>
    /// <param name="cancellationToken">Stops the reading.</param>
    /// <exception cref="ArgumentException">The destination is not one.</exception>
    /// <exception cref="SshConfigurationException">A file or option is wrong, or asks for something this library cannot
    /// do.</exception>
    public static Task<SshConfiguredClient> LoadAsync(SshConfiguredRequest request, CancellationToken cancellationToken = default) =>
        LoadAsync(request, SshEnvironment.Process, cancellationToken);

    internal static async Task<SshConfiguredClient> LoadAsync(
        SshConfiguredRequest request, SshEnvironment environment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Destination, nameof(request));
        ImmutableArray<string> options = request.Options.IsDefault ? [] : request.Options;
        ArgumentOutOfRangeException.ThrowIfGreaterThan((uint)request.OptionsBeforeDestination, (uint)options.Length, nameof(request));
        SshDestination destination = SshDestination.Parse(request.Destination);
        HashSet<string> before =
        [
            .. options.Take(request.OptionsBeforeDestination)
                .Select(o => ConfigLine.Split(o) is var (word, _) ? ConfigKeywords.Canonical(word) : ""),
        ];
        destination = destination with
        {
            User = before.Contains("user") ? null : destination.User,
            Port = before.Contains("port") ? null : destination.Port,
        };

        ImmutableArray<SshConfigFile>? files = request.ConfigurationFile switch
        {
            null => null,
            "none" => [],
            var path => [new SshConfigFile(Path.GetFullPath(path)) { CheckPermissions = false, Required = true }],
        };
        SshEnvironment own = environment.With(files, options, request.Prompts);
        SshHostConfiguration host = await own.ResolveAsync(destination, request.Command, cancellationToken, request.SessionType, options)
            .ConfigureAwait(false);
        ConfigConnection.Check(host, request.CarriesOnly, reportsPorts: true, request.AppliesSessionSettings);

        var keys = new List<SshPublicKeyCredential>();
        try
        {
            SshClientSettings settings = await own.SettingsAsync(host, keys, cancellationToken).ConfigureAwait(false);
            return new SshConfiguredClient(host, settings, keys) { Shell = own.Shell };
        }
        catch
        {
            Dispose(keys);
            throw;
        }
    }

    /// <summary>Sets up the configuration's <c>LocalForward</c>, <c>DynamicForward</c> and <c>RemoteForward</c> lines on a
    /// connection; they end with it.</summary>
    /// <param name="connection">The connection made from <see cref="Settings"/>.</param>
    /// <param name="report">Told about each forwarding that could not be made, which is otherwise passed over, and about the
    /// port a server chose for a remote forward of port 0.</param>
    /// <param name="cancellationToken">Cancels the set-up.</param>
    /// <exception cref="SshConfigurationException">A forwarding failed under <c>ExitOnForwardFailure yes</c>.</exception>
    public Task StartForwardingsAsync(SshConnection connection, Action<string>? report = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return ConfigForwards.StartAsync(connection, Configuration, cancellationToken, report);
    }

    /// <summary>Runs the configuration's <c>LocalCommand</c> when <c>PermitLocalCommand yes</c> allows it, with the user's
    /// shell and this process's input and output, and waits for it; its exit status is not looked at. Call it after the
    /// connection and its forwardings are made, as <c>ssh</c> does. Does nothing without such a command.</summary>
    /// <exception cref="SshConfigurationException">The shell cannot be started.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform has no processes.</exception>
    public Task RunLocalCommandAsync(CancellationToken cancellationToken = default) =>
        LocalCommand.RunAsync(Configuration, Shell, inheritInput: true, cancellationToken);

    /// <summary>Releases the private keys.</summary>
    public void Dispose() => Dispose(_keys);

    private static void Dispose(List<SshPublicKeyCredential> keys)
    {
        foreach (SshPublicKeyCredential credential in keys)
        {
            (credential.SigningKey as IDisposable)?.Dispose();
        }

        keys.Clear();
    }
}

/// <summary>Asks about a key that is not on file, and records it on a yes.</summary>
internal sealed class AskingHostKeyVerifier(
    ISshHostKeyVerifier known, ISshHostKeyVerifier recording, Func<SshHostKeyContext, CancellationToken, ValueTask<bool>> confirm)
    : ISshHostKeyVerifier
{
    public async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
    {
        SshHostKeyDecision decision = await known.VerifyAsync(context, cancellationToken).ConfigureAwait(false);
        if (decision.Status != SshHostKeyStatus.Unknown || !await confirm(context, cancellationToken).ConfigureAwait(false))
        {
            return decision;
        }

        // Judged again under the file's lock: a key recorded meanwhile wins over the answer.
        return await recording.VerifyAsync(context, cancellationToken).ConfigureAwait(false);
    }

    public IReadOnlyList<string> PreferredAlgorithms(string host, int port) => known.PreferredAlgorithms(host, port);

    public ValueTask<bool> WantsHostKeyProofAsync(
        SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken) =>
        recording.WantsHostKeyProofAsync(context, announced, cancellationToken);

    public ValueTask UpdateHostKeysAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken) =>
        recording.UpdateHostKeysAsync(context, hostKeys, cancellationToken);
}
