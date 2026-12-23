using System.Globalization;
using System.Text;

namespace RecursiveAI.OneSsh.Scp;

/// <summary>Writes one side of an scp conversation to a stream, flushing after each message.</summary>
internal sealed class ScpWriter(Stream stream)
{
    private static readonly byte[] Success = [0];

    /// <summary>True once a write failed because the peer had ended the transfer.</summary>
    public bool PeerClosed { get; private set; }

    public ValueTask WriteSuccessAsync(CancellationToken cancellationToken) => WriteAsync(Success, cancellationToken);

    /// <summary>An error instead of a record or an answer; after a fatal one the writer says no more.</summary>
    public ValueTask WriteErrorAsync(string message, bool fatal, CancellationToken cancellationToken) =>
        WriteAsync(Encoding.UTF8.GetBytes($"{(fatal ? '\u0002' : '\u0001')}{message.ReplaceLineEndings(" ")}\n"), cancellationToken);

    public ValueTask WriteFileAsync(int mode, long size, string name, CancellationToken cancellationToken) =>
        WriteRecordAsync('C', mode, size, name, cancellationToken);

    public ValueTask WriteDirectoryAsync(int mode, string name, CancellationToken cancellationToken) =>
        WriteRecordAsync('D', mode, 0, name, cancellationToken);

    /// <summary>The directory asked for as <c>.</c>, which <c>scp -f</c> names so.</summary>
    public ValueTask WriteOwnDirectoryAsync(int mode, CancellationToken cancellationToken) => WriteAsync(
        Encoding.ASCII.GetBytes($"D{Convert.ToString(mode & 0x1FF, 8).PadLeft(4, '0')} 0 .\n"), cancellationToken);

    public ValueTask WriteEndAsync(CancellationToken cancellationToken) => WriteAsync("E\n"u8.ToArray(), cancellationToken);

    public ValueTask WriteTimesAsync(long modified, long accessed, CancellationToken cancellationToken) =>
        WriteAsync(
            Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture,
                $"T{Math.Clamp(modified, 0, ScpText.MaxTime)} 0 {Math.Clamp(accessed, 0, ScpText.MaxTime)} 0\n")),
            cancellationToken);

    public async ValueTask WriteContentAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        try
        {
            await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException e)
        {
            throw Closed(e);
        }
    }

    /// <summary>Why <paramref name="name"/> cannot be sent, or null: a line feed would end the record early.</summary>
    public static string? Unsendable(string name) =>
        name.Length == 0 || name is "." or ".." || name.AsSpan().IndexOfAny('/', '\n', '\0') >= 0
            ? "it is empty, \".\", \"..\", or contains a slash, a line feed or NUL"
            : null;

    private ValueTask WriteRecordAsync(char kind, int mode, long size, string name, CancellationToken cancellationToken)
    {
        if (Unsendable(name) is { } why)
        {
            throw new SshScpException($"The name \"{ScpText.Printable(Encoding.UTF8.GetBytes(name))}\" cannot be sent: {why}.");
        }

        string head = string.Create(CultureInfo.InvariantCulture, $"{kind}{Convert.ToString(mode & 0x1FF, 8).PadLeft(4, '0')} {size} {name}\n");
        return WriteAsync(Encoding.UTF8.GetBytes(head), cancellationToken);
    }

    private async ValueTask WriteAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        try
        {
            await stream.WriteAsync(message, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (IOException e)
        {
            throw Closed(e);
        }
    }

    // The stream written is the peer's, so this is the peer ending the transfer and not a local file failing.
    private SshScpException Closed(IOException e)
    {
        PeerClosed = true;
        return new("The server closed the transfer.", e);
    }
}
