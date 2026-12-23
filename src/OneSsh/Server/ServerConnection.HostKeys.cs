using System.Linq;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

// Host key update and rotation (draft-miller-sshm-hostkey-update, under its "@openssh.com" names).
internal sealed partial class ServerConnection
{
    private const string ProveRequest = "hostkeys-prove-00@openssh.com";

    // The host key algorithm of the first key exchange, which also says how an RSA proof is signed.
    private string _hostKeyAlgorithm = "";
    private ReadOnlyMemory<byte> _sessionId;

    // Each key is proved once per connection: a proof is a private key operation a client can ask for.
    private readonly HashSet<SshPublicKey> _proved = [];

    private bool SignsWithSha1 => _hostKeyAlgorithm.StartsWith("ssh-rsa", StringComparison.Ordinal);

    private List<SshHostKey> AnnouncedKeys()
    {
        SshServerSettings settings = _state.Settings;
        if (!settings.AnnounceHostKeys)
        {
            return [];
        }

        // §2.2.1: a client that chose SHA-1 could not be given a proof for an RSA key.
        return
        [
            .. settings.HostKeys.Concat(settings.UpcomingHostKeys)
                .Where(k => !(SignsWithSha1 && k.PublicKey.Type == SshKeyType.Rsa))
                // A key the settings never negotiate is not announced, so it is never asked to sign either.
                .Where(k => SshAlgorithms.PermitsHostKeyType(settings.Algorithms.HostKey, k.PublicKey.TypeName))
                .DistinctBy(k => k.PublicKey),
        ];
    }

    private async ValueTask AnnounceHostKeysAsync(SshDriver driver, CancellationToken cancellationToken)
    {
        ReadOnlyMemory<byte>[] blobs = [.. AnnouncedKeys().Select(k => k.PublicKey.Blob)];
        if (blobs.Length > 0)
        {
            await CommandAsync(driver, engine => engine.SendGlobalRequest(new HostKeysRequest(blobs), wantReply: false), cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async ValueTask ProveHostKeysAsync(HostKeysProveRequest request, SshDriver driver, CancellationToken cancellationToken)
    {
        byte[]? proofs = null;
        try
        {
            proofs = await SignProofsAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // A key failed to sign.
        }

        if (proofs is null)
        {
            Refuse(ProveRequest, "a key asked for is not announced, was proved before or cannot sign");
        }

        await CommandAsync(driver, engine => engine.ReplyToGlobalRequest(proofs is not null, proofs ?? []), cancellationToken)
            .ConfigureAwait(false);
    }

    // One signature for each key, in the order asked. Null when any cannot be given.
    private async ValueTask<byte[]?> SignProofsAsync(HostKeysProveRequest request, CancellationToken cancellationToken)
    {
        List<SshHostKey> announced = AnnouncedKeys();
        var asked = new List<SshHostKey>();
        foreach (ReadOnlyMemory<byte> blob in request.HostKeys)
        {
            if (announced.Find(k => k.PublicKey.Blob.Span.SequenceEqual(blob.Span)) is not { } key || !_proved.Add(key.PublicKey))
            {
                return null;
            }

            asked.Add(key);
        }

        if (asked.Count == 0)
        {
            return null;
        }

        using var proofs = new SshWriter();
        foreach (SshHostKey key in asked)
        {
            using var data = new SshWriter();
            data.WriteString(ProveRequest);
            data.WriteString(_sessionId.Span);
            data.WriteString(key.PublicKey.Blob.Span);
            string algorithm = key.PublicKey.Type == SshKeyType.Rsa
                ? (_hostKeyAlgorithm.StartsWith("rsa-sha2-256", StringComparison.Ordinal) ? "rsa-sha2-256" : "rsa-sha2-512")
                : AlgorithmOf(key.PublicKey);
            byte[]? signature = await HostKeySignature.SignAsync([key], key.PublicKey.Blob, algorithm, data.ToArray(), cancellationToken)
                .ConfigureAwait(false);
            if (signature is null)
            {
                return null;
            }

            proofs.WriteString(signature);
        }

        return proofs.ToArray();
    }

    private static string AlgorithmOf(SshPublicKey key) => new SshReader(key.Blob.Span, "SSH public key").ReadAscii();
}
