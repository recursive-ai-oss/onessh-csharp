using System.Linq;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;

namespace RecursiveAI.OneSsh.Cli;

/// <summary><c>onessh scp [options] source ... target</c>: the classic protocol, as <c>scp -O</c>.</summary>
internal static class CopyCommand
{
    private const int CopyFailed = 1;

    /// <summary>A file here (<see cref="Destination"/> null) or on a server.</summary>
    internal readonly record struct Location(string? Destination, string Path);

    public static async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        var options = new List<string>();
        var operands = new List<string>();
        string? file = null;
        bool recursive = false;
        bool preserve = false;

        // -O asks for the classic protocol, which is the only one here; -q silences progress, of which there is none.
        var reader = new ArgumentReader(args, flags: "BOpqrv", valued: "FiJoP");
        while (reader.TryRead(out Argument argument))
        {
            switch (argument.Letter)
            {
                case null:
                    operands.Add(argument.Value!);
                    break;
                case 'B':
                    options.Add("BatchMode yes");
                    break;
                case 'F':
                    file = argument.Value;
                    break;
                case 'i':
                    options.Add(OptionLines.Identity(argument.Value!));
                    break;
                case 'J':
                    options.Add("ProxyJump " + argument.Value);
                    break;
                case 'o':
                    options.Add(argument.Value!);
                    break;
                case 'P':
                    options.Add("Port " + OptionLines.Port(argument.Value!));
                    break;
                case 'p':
                    preserve = true;
                    break;
                case 'r':
                    recursive = true;
                    break;
                case 'v':
                    Report.Verbose = true;
                    break;
            }
        }

        if (operands.Count < 2)
        {
            throw new UsageException("scp needs a source and a target.");
        }

        List<Location> sources = [.. operands.Take(operands.Count - 1).Select(Parse)];
        Location target = Parse(operands[^1]);
        bool upload = target.Destination is not null;
        if (sources.Any(s => (s.Destination is null) != upload))
        {
            throw new UsageException(upload
                ? "Copying from one server to another is not supported."
                : "One side of a copy is a server: [user@]host:path.");
        }

        if (!upload && sources.Count > 1 && !Directory.Exists(target.Path))
        {
            throw new UsageException($"{target.Path} is not a directory, and there are several sources.");
        }

        SshPrompts? prompts = UserPrompts.Create();
        Task<SshConnection> Connect(string destination) => ShellCommand.ConnectAsync(new SshConfiguredRequest
        {
            Destination = destination,
            ConfigurationFile = file,
            Options = [.. options],
            OptionsBeforeDestination = options.Count,
            Command = "scp",
            SessionType = SshConfigSessionType.Exec,
            CarriesOnly = true,
            Prompts = prompts,
        });

        var copy = new ScpOptions { Recursive = recursive, Preserve = preserve, TargetIsDirectory = sources.Count > 1 };
        int status = 0;
        var connections = new Dictionary<string, SshConnection>(StringComparer.Ordinal);
        try
        {
            foreach (Location source in sources)
            {
                string destination = (upload ? target : source).Destination!;
                if (!connections.TryGetValue(destination, out SshConnection? connection))
                {
                    connections[destination] = connection = await Connect(destination).ConfigureAwait(false);
                }

                // One file that cannot be copied does not stop the others, as with scp.
                try
                {
                    await (upload
                        ? connection.UploadAsync(source.Path, target.Path, copy)
                        : connection.DownloadAsync(source.Path, target.Path, copy)).ConfigureAwait(false);
                }
                catch (Exception ex) when (Report.IsExpected(ex) && !connection.Completion.IsCompleted)
                {
                    Report.Error(ex.Message);
                    status = CopyFailed;
                }
            }
        }
        finally
        {
            foreach (SshConnection connection in connections.Values)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
        }

        return status;
    }

    /// <summary>scp(1): <c>[user@]host:path</c> or <c>scp://[user@]host[:port][/path]</c> is remote; anything with a slash before
    /// the first colon, or no colon, is local.</summary>
    internal static Location Parse(string operand)
    {
        if (operand.StartsWith("scp://", StringComparison.Ordinal))
        {
            int slash = operand.IndexOf('/', "scp://".Length);
            string authority = slash < 0 ? operand["scp://".Length..] : operand["scp://".Length..slash];
            return new("ssh://" + authority, Home(slash < 0 ? "" : Uri.UnescapeDataString(operand[(slash + 1)..])));
        }

        int colon;
        int at = operand.IndexOf("@[", StringComparison.Ordinal);
        if (operand.StartsWith('[') || (at > 0 && !operand.AsSpan(0, at).ContainsAny('/', ':')))
        {
            int close = operand.IndexOf("]:", StringComparison.Ordinal);
            colon = close < 0 ? -1 : close + 1;
        }
        else
        {
            colon = operand.IndexOf(':', StringComparison.Ordinal);
        }

        // A drive letter is not a host.
        return colon <= 0 || operand.AsSpan(0, colon).ContainsAny('/', '\\') || (OperatingSystem.IsWindows() && colon == 1)
            ? new(null, operand)
            : new(operand[..colon], Home(operand[(colon + 1)..]));
    }

    // The remote path is sent literally, so the home directory is written as what a command starts in.
    private static string Home(string path) =>
        path is "" or "~" or "~/" ? "." : path.StartsWith("~/", StringComparison.Ordinal) ? path[2..] : path;
}
