using System.Runtime.Versioning;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Reads and writes <c>known_hosts</c> files.</summary>
[UnsupportedOSPlatform("browser")]
public static class SshKnownHosts
{
    private const int MaxLineBytes = 64 * 1024;

    /// <summary>The usable lines of a file, in order. A file that does not exist has none; comments and malformed lines, and
    /// lines over 64 KiB, are skipped.</summary>
    /// <exception cref="IOException">The file cannot be read, or is over 64 MiB.</exception>
    /// <exception cref="UnauthorizedAccessException">The file may not be read.</exception>
    public static IReadOnlyList<SshKnownHostEntry> Read(string path)
    {
        BrowserGuard.ThrowIfBrowser("known_hosts files are not used in a browser; pin the host key or use a callback (SshHostKeyVerifiers).");
        ArgumentNullException.ThrowIfNull(path);
        return Parse(path, KnownHostsFile.Read(path));
    }

    /// <summary>Appends a line for the host. Other content and the file's permissions are kept, readers never see part of a
    /// line, symbolic links are followed, and a new file is created with mode 0600 in a directory of mode 0700. A
    /// <c>path.lock</c> file is left beside it to order writers. Writing to a device such as <c>/dev/null</c> does
    /// nothing.</summary>
    /// <param name="path">The file.</param>
    /// <param name="host">The host name; it may not contain spaces, commas or pattern characters.</param>
    /// <param name="port">The port; other than 22 is written as <c>[host]:port</c>.</param>
    /// <param name="hostKey">The key to record. Nothing is checked: it is trusted because the caller says so.</param>
    /// <param name="hashHostName">Store the name hashed, as <c>HashKnownHosts yes</c> does. Default false.</param>
    /// <param name="cancellationToken">Cancels waiting for other writers.</param>
    /// <exception cref="ArgumentException">The host name cannot be written.</exception>
    /// <exception cref="IOException">The file cannot be written, or another writer held it for 10 seconds.</exception>
    public static async Task AddAsync(
        string path, string host, int port, SshPublicKey hostKey, bool hashHostName = false, CancellationToken cancellationToken = default)
    {
        BrowserGuard.ThrowIfBrowser("known_hosts files are not used in a browser; pin the host key or use a callback (SshHostKeyVerifiers).");
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(hostKey);
        if (!KnownHostName.IsWritable(host))
        {
            throw new ArgumentException("The host name cannot be written to known_hosts.", nameof(host));
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        await KnownHostsFile.UpdateAsync(path, content => Append(content, host, port, hostKey, hashHostName), cancellationToken)
            .ConfigureAwait(false);
    }

    internal static byte[] Append(byte[] content, string host, int port, SshPublicKey key, bool hash)
    {
        string name = KnownHostName.Format(host, port);
        string line = $"{(hash ? SshKnownHostEntry.HashName(name) : name)} {key.TypeName} {Convert.ToBase64String(key.Blob.Span)}\n";
        bool endLast = content.Length > 0 && content[^1] != (byte)'\n';
        return [.. content, .. endLast ? "\n"u8 : default, .. Encoding.UTF8.GetBytes(line)];
    }

    internal static List<SshKnownHostEntry> Parse(string path, ReadOnlySpan<byte> content)
    {
        var entries = new List<SshKnownHostEntry>();
        int number = 0;
        foreach (Range range in content.Split((byte)'\n'))
        {
            number++;
            ReadOnlySpan<byte> line = content[range].TrimEnd((byte)'\r');
            if (line.Length is > 0 and <= MaxLineBytes && SshKnownHostEntry.Parse(path, number, Encoding.UTF8.GetString(line)) is { } entry)
            {
                entries.Add(entry);
            }
        }

        return entries;
    }
}
