using System.Collections.Immutable;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client.Configuration;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A <c>KnownHostsCommand</c> line, split into words whose tokens are not yet expanded.</summary>
internal sealed record SshConfigKnownHostsCommand(ImmutableArray<string> Words, ConfigTokens Tokens, SshConfigOrigin Origin);

/// <summary>Runs ssh_config(5) <c>KnownHostsCommand</c>, whose output is <c>known_hosts</c> lines. As observed with OpenSSH 10.6,
/// the program is run directly, so nothing put into an argument is read by a shell, and a command that does not succeed ends the
/// connection. It never makes a key trusted by failing: every failure is thrown.</summary>
internal sealed class KnownHostsCommand(SshConfigKnownHostsCommand command, TimeSpan timeout)
{
    private const int MaxOutputBytes = 4 * 1024 * 1024;

    /// <summary>ssh sets no limit of its own; a program that only waits must not keep the connection for ever.</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    /// <param name="reason">What %I stands for: ORDER, HOSTNAME or ADDRESS.</param>
    /// <param name="host">The name or address searched for.</param>
    /// <param name="port">The port, for the form of %H.</param>
    /// <param name="key">The server's key; null before there is one.</param>
    /// <param name="cancellationToken">Kills the command.</param>
    public async Task<List<SshKnownHostEntry>> RunAsync(
        string reason, string host, int port, SshPublicKey? key, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsBrowser() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS())
        {
            throw new PlatformNotSupportedException("This platform cannot run a KnownHostsCommand.");
        }

        // The name is put into an argument, so it is held to what %h allows in a command: a leading "-" would be read as an option,
        // and on Windows a batch file is read again by cmd.exe.
        string bare = host.Replace("[", "", StringComparison.Ordinal).Replace("]", "", StringComparison.Ordinal);
        if (!KnownHostName.IsWritable(bare) || host.StartsWith('-'))
        {
            throw Error("the host's name has characters that may not be put into a command");
        }

        ConfigTokens tokens = command.Tokens with
        {
            Late = new Dictionary<char, string>
            {
                ['H'] = KnownHostName.Format(host, port),
                ['I'] = reason,
                ['t'] = key?.TypeName ?? "NONE",
                ['f'] = key?.Fingerprint ?? "NONE",
                ['K'] = key is null ? "NONE" : Convert.ToBase64String(key.Blob.Span),
            },
        };
        string[] words;
        try
        {
            command.Tokens.ForCommand(bare, 'H');
            words = [.. command.Words.Select(w => tokens.Expand(w, ConfigTokens.KnownHosts, environment: true, tilde: false, ConfigUse.Command))];
        }
        catch (FormatException ex)
        {
            throw Error(ex.Message, ex);
        }

        var start = new ProcessStartInfo(words[0])
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        foreach (string word in words.Skip(1))
        {
            start.ArgumentList.Add(word);
        }

        Process process;
        try
        {
            process = Process.Start(start)!;
        }
        catch (Win32Exception ex)
        {
            throw Error("the command cannot be started", ex);
        }

        using (process)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeout);
            bool ended = false;
            try
            {
                process.StandardInput.Close();
                // Waited for under the token: a child of the command may hold the pipe open after the command has ended.
                byte[] output = await ReadAsync(process.StandardOutput.BaseStream, deadline.Token)
                    .WaitAsync(deadline.Token).ConfigureAwait(false);
                await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
                ended = true;
                return process.ExitCode == 0
                    ? SshKnownHosts.Parse("KnownHostsCommand", output)
                    : throw Error(string.Create(CultureInfo.InvariantCulture, $"the command failed with status {process.ExitCode}"));
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw Error($"the command did not finish within {timeout.TotalSeconds:0} seconds", ex);
            }
            finally
            {
                if (!ended)
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or AggregateException)
                    {
                        // It ended by itself, or is not ours to end.
                    }
                }
            }
        }
    }

    private async Task<byte[]> ReadAsync(Stream output, CancellationToken cancellationToken)
    {
        using var all = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while ((read = await output.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (all.Length + read > MaxOutputBytes)
            {
                throw Error("the command wrote too much");
            }

            all.Write(buffer, 0, read);
        }

        return all.ToArray();
    }

    private SshConfigurationException Error(string problem, Exception? inner = null) =>
        new(problem, command.Origin.File, command.Origin.Line, "knownhostscommand", inner);
}
