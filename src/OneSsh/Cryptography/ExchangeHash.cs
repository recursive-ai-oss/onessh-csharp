using System.Security.Cryptography;

namespace RecursiveAI.OneSsh.Cryptography;

/// <summary>The hashes a key exchange produces: H over the exchange and the keys derived from K and H.</summary>
internal static class ExchangeHash
{
    /// <summary>HASH over the already encoded fields, in order (RFC 4253 §8).</summary>
    public static byte[] Compute(HashAlgorithmName hash, ReadOnlySpan<byte> fields, ReadOnlySpan<byte> encodedSharedSecret)
    {
        using var incremental = IncrementalHash.CreateHash(hash);
        incremental.AppendData(fields);
        incremental.AppendData(encodedSharedSecret);
        return incremental.GetHashAndReset();
    }

    /// <summary>Key derivation (RFC 4253 §7.2): HASH(K || H || letter || session_id), extended with HASH(K || H || key so far)
    /// until long enough. The letters are 'A' to 'F'.</summary>
    public static byte[] DeriveKey(HashAlgorithmName hash, ReadOnlySpan<byte> encodedSharedSecret, ReadOnlySpan<byte> exchangeHash,
        char letter, ReadOnlySpan<byte> sessionId, int length)
    {
        byte[] key = new byte[length];
        if (length == 0)
        {
            return key;
        }

        using var incremental = IncrementalHash.CreateHash(hash);
        Span<byte> block = stackalloc byte[64]; // the longest digest, SHA-512
        byte[] so = [];
        while (so.Length < length)
        {
            incremental.AppendData(encodedSharedSecret);
            incremental.AppendData(exchangeHash);
            if (so.Length == 0)
            {
                incremental.AppendData([(byte)letter]);
                incremental.AppendData(sessionId);
            }
            else
            {
                incremental.AppendData(so);
            }

            int written = incremental.GetHashAndReset(block);
            byte[] longer = [.. so, .. block[..written]];
            CryptographicOperations.ZeroMemory(so);
            so = longer;
        }

        so.AsSpan(0, length).CopyTo(key);
        CryptographicOperations.ZeroMemory(so);
        CryptographicOperations.ZeroMemory(block);
        return key;
    }
}
