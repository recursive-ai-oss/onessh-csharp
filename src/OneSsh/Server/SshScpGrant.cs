using RecursiveAI.OneSsh.Scp;

namespace RecursiveAI.OneSsh.Server;

/// <summary>
/// Lets a principal copy files with <c>scp -O</c> (and other clients of the classic protocol). The server serves them itself,
/// without a shell or an <c>scp</c> program, under <see cref="Root"/>, which the client sees as both <c>/</c> and its home. No name,
/// <c>..</c> or symbolic link below the root leads out of it: links are neither followed nor replaced.
/// </summary>
/// <remarks>Linux and macOS only; elsewhere the request is refused.</remarks>
public sealed record SshScpGrant
{
    /// <summary>Grants nothing until <see cref="Read"/> or <see cref="Write"/> is set.</summary>
    /// <param name="root">An absolute directory that exists. A symbolic link to one is followed: it is the operator's choice.</param>
    public SshScpGrant(string root)
    {
        ArgumentException.ThrowIfNullOrEmpty(root);
        if (!Path.IsPathFullyQualified(root))
        {
            throw new ArgumentException("The scp root must be an absolute path.", nameof(root));
        }

        Root = root;
    }

    private SshScpGrant() => Root = "";

    /// <summary>The directory everything is under.</summary>
    public string Root { get; private init; }

    /// <summary>May download.</summary>
    public bool Read { get; init; }

    /// <summary>May upload: create files and directories, and replace files.</summary>
    public bool Write { get; init; }

    /// <summary>The most bytes one upload or download may carry. Default 64 GiB.</summary>
    public long MaxBytes { get; init; } = 64L * 1024 * 1024 * 1024;

    /// <summary>The most files and directories in one transfer. Default 100,000.</summary>
    public int MaxEntries { get; init; } = 100_000;

    /// <summary>The deepest tree in one transfer. Default 64.</summary>
    public int MaxDepth { get; init; } = 64;

    // In a restriction: scp is left as the principal's policy has it.
    internal static SshScpGrant Unrestricted { get; } = new() { Read = true, Write = true, MaxBytes = long.MaxValue, MaxEntries = int.MaxValue, MaxDepth = int.MaxValue };

    internal bool Allows(ScpCommand command) => command.Upload ? Write : Read;

    // What the principal's policy (first) and a restriction of it (second) both allow. Where the principal has the built-in server
    // and the restriction leaves it out or names another root, the result grants neither direction: it must not be null, which would
    // make scp commands ordinary ones for the exec handler.
    internal static SshScpGrant? Narrow(SshScpGrant? first, SshScpGrant? second)
    {
        if (first is null)
        {
            return null;
        }

        if (second is null || (first.Root.Length > 0 && second.Root.Length > 0 && !string.Equals(first.Root, second.Root, StringComparison.Ordinal)))
        {
            return first with { Read = false, Write = false };
        }

        return first with
        {
            Root = first.Root.Length > 0 ? first.Root : second.Root,
            Read = first.Read && second.Read,
            Write = first.Write && second.Write,
            MaxBytes = Math.Min(first.MaxBytes, second.MaxBytes),
            MaxEntries = Math.Min(first.MaxEntries, second.MaxEntries),
            MaxDepth = Math.Min(first.MaxDepth, second.MaxDepth),
        };
    }
}
