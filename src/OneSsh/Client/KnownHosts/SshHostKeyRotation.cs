using System.Linq;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>What host key rotation changes in a user's <c>known_hosts</c> file.</summary>
/// <param name="Add">Keys to record for the host.</param>
/// <param name="Remove">Lines of the host whose keys the server no longer has.</param>
public sealed record SshHostKeyUpdate(IReadOnlyList<SshPublicKey> Add, IReadOnlyList<SshKnownHostEntry> Remove)
{
    /// <summary>Nothing to change.</summary>
    public static SshHostKeyUpdate None { get; } = new([], []);

    /// <summary>True when nothing changes.</summary>
    public bool IsEmpty => Add.Count == 0 && Remove.Count == 0;
}

/// <summary>Decides how to apply the keys a server proved it holds (<c>UpdateHostKeys</c>, ssh_config(5)).</summary>
public static class SshHostKeyRotation
{
    private const int MaxProvenKeys = 64;

    /// <summary>
    /// A pure function of its arguments. It changes nothing unless the key that authenticated the server is among the proven
    /// ones and stands on a line for exactly this host and port. It also changes nothing when the file says something about the
    /// host that a person evidently wrote: a marker line or a wildcard or negated pattern that matches it, a key to be added or
    /// removed that is also listed for another name, a revoked proven key, or a line to be removed that lists several names.
    /// Lines with key types this library cannot use are left alone.
    /// </summary>
    /// <param name="userEntries">The lines of the user's file, from <see cref="SshKnownHosts.Read"/>.</param>
    /// <param name="host">The host name.</param>
    /// <param name="port">The port.</param>
    /// <param name="trustedKey">The plain host key that was verified for this connection. Do not call this for a server
    /// authenticated by a certificate, or trusted by anything but the user's file.</param>
    /// <param name="provenKeys">Keys whose possession the server has proved. The caller must have checked the signatures: a key
    /// merely advertised must never be passed here. It is the server's whole set: a usable key left out counts as retired. More than 64 changes nothing.</param>
    public static SshHostKeyUpdate Plan(
        IReadOnlyList<SshKnownHostEntry> userEntries, string host, int port, SshPublicKey trustedKey, IReadOnlyList<SshPublicKey> provenKeys)
    {
        ArgumentNullException.ThrowIfNull(userEntries);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(trustedKey);
        ArgumentNullException.ThrowIfNull(provenKeys);
        if (provenKeys.Count > MaxProvenKeys || !provenKeys.Contains(trustedKey) || !KnownHostName.IsWritable(host))
        {
            return SshHostKeyUpdate.None;
        }

        string name = KnownHostName.Format(host, port);
        string bare = host.ToLowerInvariant();
        var own = new List<SshKnownHostEntry>();
        var others = new List<SshKnownHostEntry>();
        foreach (SshKnownHostEntry entry in userEntries)
        {
            bool isOwn = entry.MatchesName(name);
            if (entry.Marker != SshKnownHostMarker.None)
            {
                if (isOwn || entry.MatchesName(bare)
                    || (entry.Marker == SshKnownHostMarker.Revoked && provenKeys.Any(k => entry.HasKey(k.Blob))))
                {
                    return SshHostKeyUpdate.None;
                }
            }
            else if (isOwn)
            {
                if (entry.HasPattern)
                {
                    return SshHostKeyUpdate.None;
                }

                own.Add(entry);
            }
            else
            {
                others.Add(entry);
            }
        }

        if (!own.Exists(e => e.HasKey(trustedKey.Blob)))
        {
            return SshHostKeyUpdate.None;
        }

        SshPublicKey[] add = [.. provenKeys.Distinct().Where(k => !own.Exists(e => e.HasKey(k.Blob)))];
        SshKnownHostEntry[] remove = [.. own.Where(e => IsUsableType(e.KeyType) && !provenKeys.Any(k => e.HasKey(k.Blob)))];
        bool listedElsewhere = others.Exists(o => add.Any(k => o.HasKey(k.Blob)) || remove.Any(r => o.HasKey(r.KeyBlob)));
        return listedElsewhere || remove.Any(r => !r.IsSingleName)
            ? SshHostKeyUpdate.None
            : new SshHostKeyUpdate(add, remove);
    }

    private static bool IsUsableType(string type) => HostKeyAlgorithmNames.ForKeyType(type).Count > 0;
}
