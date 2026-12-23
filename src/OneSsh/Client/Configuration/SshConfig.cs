using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;

namespace RecursiveAI.OneSsh.Client.Configuration;

/// <summary>Resolves OpenSSH client configuration, ssh_config(5), for one destination.</summary>
[UnsupportedOSPlatform("browser")]
public static class SshConfig
{
    /// <summary>Reads the request's files and says what they ask for. No connection is opened, nothing but the named and included
    /// files is read, and no command runs except through <see cref="SshConfigRequest.RunMatchCommand"/>.</summary>
    /// <exception cref="ArgumentException">The host or user name has characters that are not allowed, or the port is out of
    /// range.</exception>
    /// <exception cref="SshConfigurationException">A file is malformed, unsafe or unreadable, or asks for something this library
    /// will not ignore.</exception>
    public static Task<SshHostConfiguration> ResolveAsync(SshConfigRequest request, CancellationToken cancellationToken = default)
    {
        BrowserGuard.ThrowIfBrowser("ssh_config files are not read in a browser; set SshClientSettings.");
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Host, nameof(request));
        ArgumentNullException.ThrowIfNull(request.LocalUserName, nameof(request));
        ArgumentNullException.ThrowIfNull(request.HomeDirectory, nameof(request));
        return new ConfigResolver(request, cancellationToken).ResolveAsync();
    }

    /// <summary>Asks the system's resolver for a name, for <see cref="SshConfigRequest.LookupHostName"/>: the name it reports,
    /// which follows CNAME records, or null when there is none.</summary>
    public static async ValueTask<string?> LookupHostNameAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        try
        {
            return (await Dns.GetHostEntryAsync(name, cancellationToken).ConfigureAwait(false)).HostName;
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Runs a <c>Match exec</c> command as ssh does: with the user's shell (<c>SHELL</c>, else <c>/bin/sh</c>;
    /// <c>cmd.exe</c> on Windows), with no input and with its standard output discarded. True when it exits with status 0. There is no
    /// time limit but the token. Pass it as <see cref="SshConfigRequest.RunMatchCommand"/> only for files the user
    /// controls.</summary>
    /// <exception cref="SshConfigurationException">The shell cannot be started, or the command was ended by a signal.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform has no processes.</exception>
    public static async ValueTask<bool> RunShellCommandAsync(SshConfigCommand command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (OperatingSystem.IsBrowser() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS())
        {
            throw new PlatformNotSupportedException("This platform cannot run Match exec commands.");
        }

        bool windows = OperatingSystem.IsWindows();
        string shell = windows ? "cmd.exe" : Environment.GetEnvironmentVariable("SHELL") is { Length: > 0 } own ? own : "/bin/sh";
        var start = new ProcessStartInfo(shell)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        if (windows)
        {
            // cmd.exe has its own quoting: with /s it strips the outer quotes and keeps the rest as written.
            start.Arguments = $"/d /s /c \"{command.Command}\"";
        }
        else
        {
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add(command.Command);
        }
        Process process;
        try
        {
            process = Process.Start(start)!;
        }
        catch (Win32Exception ex)
        {
            throw new SshConfigurationException("the shell for Match exec cannot be started", command.File, command.Line, "match", ex);
        }

        using (process)
        {
            try
            {
                process.StandardInput.Close();
                // Drain the output; a command that fills the pipe would otherwise never exit.
                Task drain = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, cancellationToken);
                await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                await drain.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw;
            }

            // 128 and above is how a death by signal is reported. A negated condition must not take that for "false".
            return !windows && process.ExitCode is > 128 and <= 192
                ? throw new SshConfigurationException("the Match exec command was ended by a signal", command.File, command.Line, "match")
                : process.ExitCode == 0;
        }
    }
}
