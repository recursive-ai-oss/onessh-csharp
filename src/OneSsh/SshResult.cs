using System.Text;

namespace RecursiveAI.OneSsh;

/// <summary>The outcome of a remote command. A non-zero exit is a result, not an exception.</summary>
public sealed class SshResult
{
    /// <summary>Creates a result.</summary>
    public SshResult(int? exitStatus, string? exitSignal, ReadOnlyMemory<byte> standardOutput, ReadOnlyMemory<byte> standardError)
    {
        ExitStatus = exitStatus;
        ExitSignal = exitSignal;
        StandardOutputBytes = standardOutput;
        StandardErrorBytes = standardError;
    }

    /// <summary>The exit status, or null when the server sent none (a signal, or a closed channel).</summary>
    public int? ExitStatus { get; }

    /// <summary>The signal name without <c>SIG</c> (RFC 4254 §6.10), or null.</summary>
    public string? ExitSignal { get; }

    /// <summary>Standard output as received.</summary>
    public ReadOnlyMemory<byte> StandardOutputBytes { get; }

    /// <summary>Standard error as received.</summary>
    public ReadOnlyMemory<byte> StandardErrorBytes { get; }

    /// <summary>Standard output decoded as UTF-8, with invalid bytes replaced.</summary>
    public string StandardOutput => Encoding.UTF8.GetString(StandardOutputBytes.Span);

    /// <summary>Standard error decoded as UTF-8, with invalid bytes replaced.</summary>
    public string StandardError => Encoding.UTF8.GetString(StandardErrorBytes.Span);

    /// <summary>True when the exit status is zero.</summary>
    public bool IsSuccess => ExitStatus == 0 && ExitSignal is null;

    /// <summary>Returns this result, or throws <see cref="SshExitException"/> unless <see cref="IsSuccess"/>.</summary>
    public SshResult EnsureSuccess() => IsSuccess ? this : throw new SshExitException(this);
}
