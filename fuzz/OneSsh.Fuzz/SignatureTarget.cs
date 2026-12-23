using System.Buffers.Binary;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Protocol.Authentication;

namespace OneSsh.Fuzz;

/// <summary>Public key and signature blobs as a client sends them before authentication. Byte 0 picks the algorithm, the next two
/// the length of the key blob; the signature blob is the rest. Verification answers true or false and throws nothing.</summary>
internal static class SignatureTarget
{
    private static readonly string[] Algorithms =
    [
        "ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            return;
        }

        int length = Math.Min(BinaryPrimitives.ReadUInt16BigEndian(data[1..]), data.Length - 3);
        if (SshPublicKey.TryParse(data.Slice(3, length), out SshPublicKey? key))
        {
            SshSignatures.Verify(key!, Algorithms[data[0] % Algorithms.Length], "message"u8, data[(3 + length)..]);
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        using ISigningKey key = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
        SshPublicKeyCredential credential = SshCredential.Key(key);
        byte[] signature = credential.SignAsync("ssh-ed25519", "message"u8.ToArray()).AsTask().GetAwaiter().GetResult();
        ReadOnlySpan<byte> blob = credential.PublicKey.Blob.Span;
        File.WriteAllBytes(Path.Combine(directory, "ed25519"), [0, (byte)(blob.Length >> 8), (byte)blob.Length, .. blob, .. signature]);
    }
}
