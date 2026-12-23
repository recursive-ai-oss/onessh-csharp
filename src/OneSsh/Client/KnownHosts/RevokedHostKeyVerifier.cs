using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary><c>RevokedHostKeys</c> (ssh_config(5)) as plain lists of public keys: a listed key is refused before anything else is
/// asked, so it can be neither trusted nor recorded. A file that cannot be read, or has a line that is not a public key, refuses
/// every host key, as <c>ssh</c> does.</summary>
internal sealed class RevokedHostKeyVerifier(ISshHostKeyVerifier inner, ImmutableArray<string> paths) : ISshHostKeyVerifier
{
    private const int MaxFileBytes = 4 * 1024 * 1024;

    public async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        List<(ReadOnlyMemory<byte> Blob, string Location)> revoked = Read();
        foreach ((ReadOnlyMemory<byte> blob, string location) in revoked)
        {
            // Public keys, so an ordinary comparison. A certificate is refused for its own key and for its authority's.
            if (blob.Span.SequenceEqual(context.HostKey.Blob.Span)
                || (context.Certificate is { } certificate && blob.Span.SequenceEqual(certificate.SignatureKey.Blob.Span)))
            {
                return new SshHostKeyDecision(SshHostKeyStatus.Revoked, location);
            }
        }

        return await inner.VerifyAsync(context, cancellationToken).ConfigureAwait(false);
    }

    public IReadOnlyList<string> PreferredAlgorithms(string host, int port) => inner.PreferredAlgorithms(host, port);

    public ValueTask<bool> WantsHostKeyProofAsync(
        SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken) =>
        inner.WantsHostKeyProofAsync(context, announced, cancellationToken);

    public ValueTask UpdateHostKeysAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken)
    {
        // A server that announces a revoked key gets nothing recorded.
        List<(ReadOnlyMemory<byte> Blob, string Location)> revoked = Read();
        return hostKeys.Any(key => revoked.Exists(r => r.Blob.Span.SequenceEqual(key.Blob.Span)))
            ? default
            : inner.UpdateHostKeysAsync(context, hostKeys, cancellationToken);
    }

    // Read each time: a key revoked while the program runs is refused from then on.
    private List<(ReadOnlyMemory<byte> Blob, string Location)> Read()
    {
        var keys = new List<(ReadOnlyMemory<byte>, string)>();
        foreach (string path in paths)
        {
            byte[] content = ReadFile(path);

            // PROTOCOL.krl: the magic of a key revocation list.
            if (content.AsSpan().StartsWith("SSHKRL\n\0"u8))
            {
                throw Refused(path, 0, "it is a key revocation list (KRL), which this library cannot read; give a list of public keys");
            }

            int number = 0;
            foreach (string line in Encoding.UTF8.GetString(content).Split('\n'))
            {
                number++;
                ReadOnlySpan<char> text = line.AsSpan().Trim();
                if (!text.IsEmpty && text[0] != '#')
                {
                    keys.Add((Blob(text.ToString()) ?? throw Refused(path, number, "the line is not a public key"), $"{path}:{number}"));
                }
            }
        }

        return keys;
    }

    // "type base64 [comment]". The type need not be one we can use: the blob is all that is compared.
    private static ReadOnlyMemory<byte>? Blob(string line)
    {
        string[] fields = line.Split([' ', '\t'], 3, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 2)
        {
            return null;
        }

        byte[] blob = new byte[fields[1].Length];
        if (!Convert.TryFromBase64String(fields[1], blob, out int length) || length < 4)
        {
            return null;
        }

        // RFC 4253 section 6.6: a key blob starts with the name of its type.
        uint name = BinaryPrimitives.ReadUInt32BigEndian(blob);
        if (name > length - 4 || !string.Equals(Encoding.ASCII.GetString(blob, 4, (int)name), fields[0], StringComparison.Ordinal))
        {
            return null;
        }

        // A certificate in the list revokes the key in it.
        if (fields[0].Contains("-cert-", StringComparison.Ordinal))
        {
            return SshCertificate.TryParse(blob.AsSpan(0, length), out SshCertificate? certificate) ? certificate!.PublicKey.Blob : null;
        }

        return blob.AsMemory(0, length);
    }

    private static byte[] ReadFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var content = new MemoryStream();
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = stream.Read(buffer)) > 0)
            {
                content.Write(buffer, 0, read);
                if (content.Length > MaxFileBytes)
                {
                    throw Refused(path, 0, "it is over 4 MiB");
                }
            }

            return content.ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw Refused(path, 0, $"it cannot be read: {ex.Message}");
        }
    }

    private static SshConfigurationException Refused(string path, int line, string why) =>
        new($"RevokedHostKeys: {why.TrimEnd('.')}. Every host key is refused until the file can be checked.", path, line, "revokedhostkeys");
}
