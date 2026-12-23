namespace RecursiveAI.OneSsh;

/// <summary>An <c>ssh_config</c> file cannot be used: it is malformed, it may be changed by other users, or it asks for something
/// this library will not silently ignore. The message names the file and line.</summary>
public sealed class SshConfigurationException : SshException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="problem">What is wrong.</param>
    /// <param name="file">The file, or null when no one file is at fault.</param>
    /// <param name="line">The line, from 1, or 0 for the whole file.</param>
    /// <param name="keyword">The keyword at fault, in lower case, or null.</param>
    /// <param name="innerException">The underlying failure, if any.</param>
    public SshConfigurationException(string problem, string? file = null, int line = 0, string? keyword = null, Exception? innerException = null)
        : base(file is null ? problem : line > 0 ? $"{file} line {line}: {problem}" : $"{file}: {problem}", innerException)
    {
        FileName = file;
        Line = line;
        Keyword = keyword;
    }

    /// <summary>The file, or null.</summary>
    public string? FileName { get; }

    /// <summary>The line, from 1, or 0.</summary>
    public int Line { get; }

    /// <summary>The keyword at fault, in lower case, or null.</summary>
    public string? Keyword { get; }
}
