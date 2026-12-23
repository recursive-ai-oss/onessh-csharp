using System.Reflection;

namespace RecursiveAI.OneSsh.Cli;

internal static class Program
{
    /// <summary>What <c>ssh</c> exits with when the failure is its own and not the remote command's.</summary>
    public const int Failed = 255;

    private const string Usage = """
        usage: onessh [-AaNTtvXxY] [-D [bind:]port] [-F file] [-I module] [-i identity] [-J hops] [-L forward]
                      [-l user] [-o option] [-p port] [-R forward] [user@]host [command [argument ...]]
               onessh scp [-Bpqrv] [-F file] [-i identity] [-J hops] [-o option] [-P port] source ... target
               onessh keyscan [-p port] [-t types] [-T seconds] host ...
               onessh serve --authorized-keys file [grant ...] [--listen address[:port]] [--host-key file]
                            [--revoked-keys file]
               onessh keygen -s ca_key -I id -n principals [-h] [-V validity] [-z serial] [-O option] key.pub ...
               onessh keygen -L -f certificate
               onessh keygen -k -f krl [-u] [-s ca.pub] [-z version] [file ...]
               onessh keygen -Q [-l] -f krl [file ...]

        "onessh -V" prints the version. "onessh serve --help" lists what a server can grant, "onessh keygen --help"
        what certificates and revocation lists take.

        """;

    private static async Task<int> Main(string[] args)
    {
        try
        {
            return args switch
            {
                [] => Fail(Usage),
                ["-h" or "--help"] => Print(Usage),
                ["-V" or "--version"] => Print($"onessh {Version}\n"),
                ["scp", .. var rest] => await CopyCommand.RunAsync(rest).ConfigureAwait(false),
                ["keyscan", .. var rest] => await KeyScanCommand.RunAsync(rest).ConfigureAwait(false),
                ["keygen", .. var rest] => await KeygenCommand.RunAsync(rest).ConfigureAwait(false),
                ["serve", .. var rest] => await ServeCommand.RunAsync(rest).ConfigureAwait(false),
                _ => await ShellCommand.RunAsync(args).ConfigureAwait(false),
            };
        }
        catch (UsageException ex)
        {
            Report.Error(ex.Message);
            return Fail("Run \"onessh --help\" for the usage.\n");
        }
        catch (Exception ex) when (Report.IsExpected(ex))
        {
            Report.Error(Report.Describe(ex));
            return Failed;
        }
    }

    private static string Version =>
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "unknown";

    private static int Print(string text)
    {
        Console.Out.Write(text);
        return 0;
    }

    private static int Fail(string text)
    {
        Console.Error.Write(text);
        return Failed;
    }
}
