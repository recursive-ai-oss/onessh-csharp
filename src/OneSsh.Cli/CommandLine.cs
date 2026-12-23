using System.Globalization;

namespace RecursiveAI.OneSsh.Cli;

/// <summary>A command line that is not understood.</summary>
internal sealed class UsageException(string message) : Exception(message);

/// <summary>One option (<see cref="Letter"/> and, when it takes one, <see cref="Value"/>) or one operand (no letter).</summary>
internal readonly record struct Argument(char? Letter, string? Value);

/// <summary>Reads a command line the way <c>ssh</c> and <c>scp</c> do: letters may be grouped (<c>-vN</c>), a value may be
/// attached (<c>-p22</c>) or follow, options may come after operands, and <c>--</c> ends them. A letter that is not listed is an
/// error.</summary>
internal sealed class ArgumentReader(IReadOnlyList<string> args, string flags, string valued)
{
    private int _next;
    private int _letter;
    private bool _operandsOnly;

    /// <summary>What has not been read yet.</summary>
    public IEnumerable<string> Rest
    {
        get
        {
            for (int i = _next; i < args.Count; i++)
            {
                yield return args[i];
            }
        }
    }

    public bool TryRead(out Argument argument)
    {
        while (_next < args.Count)
        {
            string current = args[_next];
            if (_letter == 0)
            {
                if (!_operandsOnly && current == "--")
                {
                    _operandsOnly = true;
                    _next++;
                    continue;
                }

                if (_operandsOnly || current.Length < 2 || current[0] != '-')
                {
                    _next++;
                    argument = new(null, current);
                    return true;
                }

                _letter = 1;
            }

            char letter = current[_letter++];
            string? value = null;
            if (valued.Contains(letter, StringComparison.Ordinal))
            {
                if (_letter < current.Length)
                {
                    value = current[_letter..];
                }
                else if (++_next < args.Count)
                {
                    value = args[_next];
                }
                else
                {
                    throw new UsageException($"-{letter} needs a value.");
                }

                _letter = current.Length;
            }
            else if (!flags.Contains(letter, StringComparison.Ordinal))
            {
                throw new UsageException(current.StartsWith("--", StringComparison.Ordinal)
                    ? $"{current} is not an option."
                    : $"-{letter} is not an option.");
            }

            if (_letter >= current.Length)
            {
                _letter = 0;
                _next++;
            }

            argument = new(letter, value);
            return true;
        }

        argument = default;
        return false;
    }

    /// <summary>Whether the options have been ended by <c>--</c>.</summary>
    public bool OptionsEnded => _operandsOnly;
}

/// <summary>Turns command line values into the configuration lines that <c>ssh -o</c> takes.</summary>
internal static class OptionLines
{
    public static string Quote(string value) =>
        "\"" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";

    public static int Port(string text, int smallest = 1) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int port) && port >= smallest && port <= 65535
            ? port
            : throw new UsageException($"\"{text}\" is not a port.");

    public static string Identity(string path)
    {
        // ssh(1) -i: a missing file is warned about and passed over.
        string full = path.StartsWith('~') ? path : Path.GetFullPath(path);
        if (!path.StartsWith('~') && !File.Exists(full) && !path.Contains('%', StringComparison.Ordinal))
        {
            Report.Warning($"there is no identity file {path}.");
        }

        return "IdentityFile " + Quote(full);
    }

    /// <summary>The line for <c>-L</c>, <c>-R</c> or <c>-D</c>.</summary>
    /// <remarks>ssh(1) writes a forwarding as one word with colons, <c>[bind:]port:host:hostport</c>, where a part may also be a
    /// socket path and an IPv6 address is in brackets; ssh_config(5) writes it as two words.</remarks>
    public static string Forward(char letter, string specification)
    {
        List<string> parts = Split(specification);
        bool IsPath(string part) => part.Contains('/', StringComparison.Ordinal);
        UsageException Bad() => new($"-{letter} {specification}: not a forwarding.");

        if (parts.Count == 0)
        {
            throw Bad();
        }

        if (letter == 'D')
        {
            return parts.Count <= 2 ? $"DynamicForward {Listen(parts)}" : throw Bad();
        }

        // The destination is the last one or two parts: a socket path, or a host and a port.
        int target = IsPath(parts[^1]) ? 1 : 2;
        if (letter == 'R' && parts.Count <= 2 && !(parts.Count == 2 && IsPath(parts[1])))
        {
            return $"RemoteForward {Listen(parts)}";
        }

        if (parts.Count <= target || parts.Count - target > 2)
        {
            throw Bad();
        }

        string destination = target == 1 ? parts[^1] : $"{parts[^2]}:{parts[^1]}";
        return $"{(letter == 'L' ? "LocalForward" : "RemoteForward")} {Listen(parts[..^target])} {Quote(destination)}";

        string Listen(List<string> listen) => listen switch
        {
            [var one] => Quote(one),
            // An empty address means every address.
            [var address, var port] when !IsPath(address) => Quote($"{(address.Length == 0 ? "*" : address)}:{port}"),
            _ => throw Bad(),
        };
    }

    // Splits at the colons outside brackets; the brackets stay.
    private static List<string> Split(string text)
    {
        var parts = new List<string>();
        int start = 0;
        bool bracketed = false;
        for (int i = 0; i < text.Length; i++)
        {
            bracketed = text[i] switch { '[' => true, ']' => false, _ => bracketed };
            if (text[i] == ':' && !bracketed)
            {
                parts.Add(text[start..i]);
                start = i + 1;
            }
        }

        if (text.Length > 0)
        {
            parts.Add(text[start..]);
        }

        return parts;
    }
}
