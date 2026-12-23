using System.Collections.Immutable;
using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client.Forwarding;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Host key rotation (<c>hostkeys-00@openssh.com</c>, draft-miller-sshm-hostkey-update): asks the server to prove it
/// holds the keys it announced and hands the proven set to the verifier. Anything unexpected changes nothing.</summary>
internal static class HostKeyUpdater
{
    public const int MaxKeys = 32;
    public const int MaxKeyBytes = 8 * 1024;
    private const string ProveName = "hostkeys-prove-00@openssh.com";

    public static async Task RunAsync(
        SshDriver driver, RemoteForwards globals, SshClientSettings settings, SshHostKeyContext context,
        IReadOnlyList<ReadOnlyMemory<byte>> announced, CancellationToken closing)
    {
        if (context.Certificate is not null || Read(announced, settings.MinimumRsaKeyBits, settings.Algorithms.HostKey) is not { } keys || !keys.Contains(context.HostKey)
            || !await settings.HostKeyVerifier.WantsHostKeyProofAsync(context, keys, closing).ConfigureAwait(false))
        {
            return;
        }

        // The key exchange already proved the key that authenticated the server.
        List<SshPublicKey> unproven = keys.FindAll(k => !k.Equals(context.HostKey));
        if (unproven.Count > 0)
        {
            var request = new HostKeysProveRequest([.. unproven.Select(k => (ReadOnlyMemory<byte>)k.Blob.ToArray())]);
            byte[] sessionId;
            lock (driver.Gate)
            {
                if (driver.IsClosed)
                {
                    return;
                }

                sessionId = driver.Engine.SessionId.ToArray();
            }

            using var deadline = new CancellationTokenSource(settings.ConnectTimeout, settings.TimeProvider);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(closing, deadline.Token);
            Task<GlobalReply> sent = await globals.SendAsync(driver, request, null, linked.Token).ConfigureAwait(false);
            GlobalReply reply = await sent.WaitAsync(linked.Token).ConfigureAwait(false);
            if (!reply.Success || !Proves(reply.Data.Span, sessionId, unproven))
            {
                return;
            }
        }

        await settings.HostKeyVerifier.UpdateHostKeysAsync(context, keys, closing).ConfigureAwait(false);
    }

    /// <summary>The announced keys of the types this library can use, or null when the announcement cannot be taken as a whole:
    /// a key left out would count as retired.</summary>
    private static List<SshPublicKey>? Read(IReadOnlyList<ReadOnlyMemory<byte>> announced, int minimumRsaKeyBits,
        ImmutableArray<string> hostKeyAlgorithms)
    {
        if (announced.Count > MaxKeys)
        {
            return null;
        }

        var keys = new List<SshPublicKey>();
        foreach (ReadOnlyMemory<byte> blob in announced)
        {
            if (blob.Length > MaxKeyBytes)
            {
                return null;
            }

            try
            {
                var reader = new SshReader(blob.Span);
                // A type the settings never negotiate is left out, as ssh does: it is neither proved nor kept.
                string type = reader.ReadAscii();
                if (HostKeyAlgorithmNames.ForKeyType(type).Count == 0 || !SshAlgorithms.PermitsHostKeyType(hostKeyAlgorithms, type))
                {
                    continue;
                }

                SshPublicKey key = SshPublicKey.Parse(blob.ToArray());
                if (key.Type == SshKeyType.Rsa && key.KeySizeBits < minimumRsaKeyBits)
                {
                    return null;
                }

                if (!keys.Contains(key))
                {
                    keys.Add(key);
                }
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException or NotSupportedException)
            {
                return null;
            }
        }

        return keys;
    }

    /// <summary>One signature for each key, in order, over the request name, the session identifier and the key.</summary>
    private static bool Proves(ReadOnlySpan<byte> reply, ReadOnlySpan<byte> sessionId, List<SshPublicKey> keys)
    {
        try
        {
            var reader = new SshReader(reply);
            foreach (SshPublicKey key in keys)
            {
                ReadOnlySpan<byte> signature = reader.ReadString();
                string algorithm = key.TypeName;
                if (key.Type == SshKeyType.Rsa)
                {
                    // Never the SHA-1 ssh-rsa signature.
                    algorithm = new SshReader(signature).ReadAscii();
                    if (algorithm is not ("rsa-sha2-256" or "rsa-sha2-512"))
                    {
                        return false;
                    }
                }

                using var data = new SshWriter();
                data.WriteString(ProveName);
                data.WriteString(sessionId);
                data.WriteString(key.Blob.Span);
                if (!SshSignatures.Verify(key, algorithm, data.ToArray(), signature))
                {
                    return false;
                }
            }

            return reader.Remaining.IsEmpty;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }
}
