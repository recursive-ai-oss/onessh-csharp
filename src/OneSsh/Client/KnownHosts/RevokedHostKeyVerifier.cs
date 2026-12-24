using System.Collections.Immutable;
using System.Linq;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary><c>RevokedHostKeys</c> (ssh_config(5)), as key revocation lists or lists of public keys: a revoked key or host
/// certificate is refused before anything else is asked, so it can be neither trusted nor recorded. A file that cannot be read,
/// or is not wholly understood, refuses every host key, as <c>ssh</c> does.</summary>
internal sealed class RevokedHostKeyVerifier(ISshHostKeyVerifier inner, ImmutableArray<string> paths) : ISshHostKeyVerifier
{
    private readonly ImmutableArray<RevocationFile> _files = [.. paths.Select(path => new RevocationFile(path))];

    public async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (RevocationList list in Read())
        {
            if (list.Find(context.HostKey, context.Certificate) is { } location)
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
        List<RevocationList> lists = Read();
        return hostKeys.Any(key => lists.Exists(list => list.Find(key, null) is not null))
            ? default
            : inner.UpdateHostKeysAsync(context, hostKeys, cancellationToken);
    }

    // Every file is looked at each time: a key revoked while the program runs is refused from then on, within a second at the
    // latest (RevocationFile.Reuse).
    private List<RevocationList> Read()
    {
        var lists = new List<RevocationList>(_files.Length);
        foreach (RevocationFile file in _files)
        {
            try
            {
                lists.Add(file.Load());
            }
            catch (RevocationFileException e)
            {
                throw new SshConfigurationException(
                    $"RevokedHostKeys: {e.Message.TrimEnd('.')}. Every host key is refused until the file can be checked.",
                    file.Path, e.Line, "revokedhostkeys");
            }
        }

        return lists;
    }
}
