using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using RecursiveAI.OneSsh.Client.Configuration;

namespace RecursiveAI.OneSsh.Client;

/// <summary>ssh_config(5) <c>LocalCommand</c>: run on this machine once connected, only under <c>PermitLocalCommand yes</c>.
/// The command line came out of the configuration with its tokens already checked.</summary>
internal static class LocalCommand
{
    /// <param name="host">The resolved destination.</param>
    /// <param name="shell">The user's shell (<c>SHELL</c>); null or empty for <c>/bin/sh</c>.</param>
    /// <param name="inheritInput">Whether the command reads this process's standard input, as under ssh. A program that only
    /// calls the library keeps its input to itself.</param>
    /// <param name="cancellationToken">Kills the command.</param>
    public static async Task RunAsync(SshHostConfiguration host, string? shell, bool inheritInput, CancellationToken cancellationToken)
    {
        if (host.GetValue("permitlocalcommand") != "yes" || host.GetValue("localcommand") is not { } command
            || command.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (OperatingSystem.IsBrowser() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS())
        {
            throw new PlatformNotSupportedException("This platform cannot run a LocalCommand.");
        }

        var start = new ProcessStartInfo { UseShellExecute = false, RedirectStandardInput = !inheritInput };
        if (OperatingSystem.IsWindows())
        {
            start.FileName = "cmd.exe";
            start.Arguments = $"/d /s /c \"{command}\"";
        }
        else
        {
            start.FileName = string.IsNullOrEmpty(shell) ? "/bin/sh" : shell;
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add(command);
        }

        Process process;
        try
        {
            process = Process.Start(start)!;
        }
        catch (Win32Exception ex)
        {
            SshConfigOrigin? origin = host.Settings.FirstOrDefault(s => s.Keyword == "localcommand")?.Origin;
            throw new SshConfigurationException("the shell for LocalCommand cannot be started", origin?.File, origin?.Line ?? 0, "localcommand", ex);
        }

        using (process)
        {
            try
            {
                if (!inheritInput)
                {
                    process.StandardInput.Close();
                }

                // As under ssh, the exit status is not looked at.
                await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw;
            }
        }
    }
}
