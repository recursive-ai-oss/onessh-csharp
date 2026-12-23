using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
#if ONECRYPTO_CHACHA20_POLY1305 || ONECRYPTO_AES_CTR || ONECRYPTO_UMAC
using RecursiveAI.OneCrypto.Primitives;
#endif

namespace RecursiveAI.OneSsh.Cryptography;

/// <summary>One direction's packet protection under one set of keys: a cipher with its MAC, or an AEAD. Packets are
/// <c>uint32 packet_length, byte padding_length, payload, padding, tag</c> (RFC 4253 §6) and are processed in place, once each
/// and in sequence order, with no allocation.</summary>
internal abstract class PacketProtector : IDisposable
{
    /// <summary>The tag or MAC length in bytes.</summary>
    public abstract int TagLength { get; }

    /// <summary>The padding alignment: the cipher block size, at least 8.</summary>
    public abstract int BlockSize { get; }

    /// <summary>True when the four length bytes are not part of the aligned, encrypted region (AEAD and encrypt-then-MAC).</summary>
    public abstract bool LengthIsSeparate { get; }

    /// <summary>How many bytes of a packet must arrive before its length is known: 4, or one cipher block for CTR and CBC with a
    /// MAC over the plaintext.</summary>
    public abstract int LengthPrefixSize { get; }

    /// <summary>True when the length is read by decrypting data an attacker may have chosen (CBC with a MAC over the plaintext),
    /// so a bad length must end the connection no sooner and no differently than a bad MAC.</summary>
    public virtual bool HidesLengthFailures => false;

    /// <summary>Returns packet_length from the first <see cref="LengthPrefixSize"/> bytes, decrypting them in place when the mode
    /// does that. The value is not yet authenticated: the caller bounds it before buffering the packet.</summary>
    public abstract uint OpenLength(uint sequenceNumber, Span<byte> prefix);

    /// <summary>Verifies the tag and decrypts the whole packet in place (its prefix already passed to <see cref="OpenLength"/>).
    /// False means the integrity check failed and the connection must close.</summary>
    public abstract bool Open(uint sequenceNumber, Span<byte> packet);

    /// <summary>Encrypts and authenticates in place. The span holds the plaintext packet followed by <see cref="TagLength"/> free bytes.</summary>
    public abstract void Seal(uint sequenceNumber, Span<byte> packet);

    /// <summary>Zeroes the keys.</summary>
    public abstract void Dispose();
}

/// <summary>The sizes of a cipher.</summary>
internal readonly record struct CipherSpec(string Name, int KeyLength, int IvLength, int BlockSize, bool IsAead)
{
    public static CipherSpec? Find(string name) => name switch
    {
        // PROTOCOL.chacha20poly1305: two 256-bit keys, no IV.
        "chacha20-poly1305@openssh.com" => new(name, 64, 0, 8, true),
        "aes128-gcm@openssh.com" => new(name, 16, 12, 16, true),
        "aes256-gcm@openssh.com" => new(name, 32, 12, 16, true),
        "aes128-ctr" or "aes128-cbc" => new(name, 16, 16, 16, false),
        "aes192-ctr" or "aes192-cbc" => new(name, 24, 16, 16, false),
        "aes256-ctr" or "aes256-cbc" => new(name, 32, 16, 16, false),
        "3des-cbc" => new(name, 24, 8, 8, false),
        _ => null,
    };

    public bool IsCbc => Name.EndsWith("-cbc", StringComparison.Ordinal);
}

/// <summary>The sizes of a MAC and its ordering.</summary>
internal readonly record struct MacSpec(string Name, int KeyLength, int TagLength, bool EncryptThenMac)
{
    public static MacSpec? Find(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        bool etm = name.EndsWith("-etm@openssh.com", StringComparison.Ordinal);
        string baseName = etm ? name[..^"-etm@openssh.com".Length] : name.Replace("@openssh.com", string.Empty, StringComparison.Ordinal);
        return baseName switch
        {
            "hmac-sha2-256" => new(name, 32, 32, etm),
            "hmac-sha2-512" => new(name, 64, 64, etm),
            "hmac-sha1" => new(name, 20, 20, etm),
            "hmac-sha1-96" => new(name, 20, 12, etm),
            "hmac-md5" => new(name, 16, 16, etm),
            "hmac-md5-96" => new(name, 16, 12, etm),
            "umac-64" => new(name, 16, 8, etm),
            "umac-128" => new(name, 16, 16, etm),
            _ => null,
        };
    }
}

/// <summary>Creates protectors for negotiated algorithms.</summary>
internal static class PacketProtectors
{
    /// <summary>Creates one direction's protector. <paramref name="mac"/> is null for AEAD ciphers. The keys are copied.</summary>
    public static PacketProtector Create(CipherSpec cipher, MacSpec? mac, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> macKey, bool sending)
    {
        if (cipher.IsAead)
        {
#if ONECRYPTO_CHACHA20_POLY1305
            if (cipher.Name == "chacha20-poly1305@openssh.com")
            {
                return new ChaCha20Poly1305Protector(key);
            }
#endif
            if (cipher.Name is "aes128-gcm@openssh.com" or "aes256-gcm@openssh.com")
            {
                return new AesGcmProtector(key, iv);
            }

            throw Unavailable(cipher.Name);
        }

        MacSpec spec = mac ?? throw new ArgumentNullException(nameof(mac));
        CreateStream(cipher, key, iv, sending, out PacketCipher stream);
        CreateAuthenticator(spec, macKey, out PacketMac authenticator);
        return new MacProtector(stream, authenticator, spec.EncryptThenMac);
    }

    private static void CreateStream(CipherSpec cipher, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, bool sending, out PacketCipher stream)
    {
        if (cipher.IsCbc)
        {
            stream = new CbcCipher(cipher.Name == "3des-cbc" ? CreateTripleDes() : Aes.Create(), key, iv, sending);
            return;
        }

#if ONECRYPTO_AES_CTR
        if (cipher.Name.EndsWith("-ctr", StringComparison.Ordinal))
        {
            stream = new CtrCipher(key, iv);
            return;
        }
#endif
        throw Unavailable(cipher.Name);
    }

    [SuppressMessage("Security", "CA5350", Justification = "3des-cbc (RFC 4253 section 6.3) is for old peers and off unless the caller names it.")]
    private static TripleDES CreateTripleDes() => TripleDES.Create();

    private static void CreateAuthenticator(MacSpec mac, ReadOnlySpan<byte> key, out PacketMac authenticator)
    {
        if (mac.Name.StartsWith("umac-", StringComparison.Ordinal))
        {
#if ONECRYPTO_UMAC
            authenticator = new UmacMac(key, mac.TagLength);
            return;
#else
            throw Unavailable(mac.Name);
#endif
        }

        HashAlgorithmName hash = mac.Name.StartsWith("hmac-sha2-256", StringComparison.Ordinal) ? HashAlgorithmName.SHA256
            : mac.Name.StartsWith("hmac-sha2-512", StringComparison.Ordinal) ? HashAlgorithmName.SHA512
            : mac.Name.StartsWith("hmac-sha1", StringComparison.Ordinal) ? HashAlgorithmName.SHA1
            : HashAlgorithmName.MD5;
        authenticator = new HmacMac(hash, key, mac.TagLength);
    }

    private static NotSupportedException Unavailable(string name) => new($"The algorithm {name} is not available in this build.");
}

/// <summary>The unprotected packets before the first NEWKEYS.</summary>
internal sealed class PlaintextProtector : PacketProtector
{
    public override int TagLength => 0;

    public override int BlockSize => 8;

    public override bool LengthIsSeparate => false;

    public override int LengthPrefixSize => 4;

    public override uint OpenLength(uint sequenceNumber, Span<byte> prefix) => BinaryPrimitives.ReadUInt32BigEndian(prefix);

    public override bool Open(uint sequenceNumber, Span<byte> packet) => true;

    public override void Seal(uint sequenceNumber, Span<byte> packet)
    {
    }

    public override void Dispose()
    {
    }
}

/// <summary>AES-GCM (RFC 5647): the length is authenticated but not encrypted; the nonce is a 4-byte fixed field and an 8-byte
/// invocation counter that steps once per packet.</summary>
internal sealed class AesGcmProtector : PacketProtector
{
    private const int Tag = 16;
    private readonly AesGcm _gcm;
    private readonly byte[] _nonce;

    public AesGcmProtector(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        _gcm = new AesGcm(key, Tag);
        _nonce = iv.ToArray();
    }

    public override int TagLength => Tag;

    public override int BlockSize => 16;

    public override bool LengthIsSeparate => true;

    public override int LengthPrefixSize => 4;

    public override uint OpenLength(uint sequenceNumber, Span<byte> prefix) => BinaryPrimitives.ReadUInt32BigEndian(prefix);

    public override bool Open(uint sequenceNumber, Span<byte> packet)
    {
        Span<byte> body = packet[4..^Tag];
        try
        {
            _gcm.Decrypt(_nonce, body, packet[^Tag..], body, packet[..4]);
        }
        catch (AuthenticationTagMismatchException)
        {
            return false;
        }

        Step();
        return true;
    }

    public override void Seal(uint sequenceNumber, Span<byte> packet)
    {
        Span<byte> body = packet[4..^Tag];
        _gcm.Encrypt(_nonce, body, body, packet[^Tag..], packet[..4]);
        Step();
    }

    public override void Dispose()
    {
        _gcm.Dispose();
        CryptographicOperations.ZeroMemory(_nonce);
    }

    private void Step()
    {
        Span<byte> counter = _nonce.AsSpan(4);
        BinaryPrimitives.WriteUInt64BigEndian(counter, BinaryPrimitives.ReadUInt64BigEndian(counter) + 1);
    }
}

/// <summary>A cipher that carries its state from packet to packet.</summary>
internal abstract class PacketCipher : IDisposable
{
    public abstract int BlockSize { get; }

    /// <summary>Encrypts or decrypts, as constructed, in place; a whole number of blocks.</summary>
    public abstract void Transform(Span<byte> data);

    public abstract void Dispose();
}

/// <summary>A MAC over the sequence number and packet bytes (RFC 4253 §6.4).</summary>
internal abstract class PacketMac : IDisposable
{
    public abstract int TagLength { get; }

    public abstract void Compute(uint sequenceNumber, ReadOnlySpan<byte> data, Span<byte> tag);

    public abstract void Dispose();
}

internal sealed class HmacMac : PacketMac
{
    private readonly IncrementalHash _hmac;
    private readonly int _tagLength;

    public HmacMac(HashAlgorithmName hash, ReadOnlySpan<byte> key, int tagLength)
    {
        _hmac = IncrementalHash.CreateHMAC(hash, key);
        _tagLength = tagLength;
    }

    public override int TagLength => _tagLength;

    public override void Compute(uint sequenceNumber, ReadOnlySpan<byte> data, Span<byte> tag)
    {
        Span<byte> sequence = stackalloc byte[4]; // uint32
        BinaryPrimitives.WriteUInt32BigEndian(sequence, sequenceNumber);
        _hmac.AppendData(sequence);
        _hmac.AppendData(data);
        Span<byte> full = stackalloc byte[64]; // the longest digest, SHA-512
        _hmac.GetHashAndReset(full);
        full[.._tagLength].CopyTo(tag);
        CryptographicOperations.ZeroMemory(full);
    }

    public override void Dispose() => _hmac.Dispose();
}

#if ONECRYPTO_UMAC
/// <summary>UMAC (<c>PROTOCOL</c> §1.1): the sequence number is the 8-byte nonce, not part of the message.</summary>
internal sealed class UmacMac(ReadOnlySpan<byte> key, int tagLength) : PacketMac
{
    private readonly Umac _umac = new(key, tagLength);

    public override int TagLength => tagLength;

    public override void Compute(uint sequenceNumber, ReadOnlySpan<byte> data, Span<byte> tag)
    {
        Span<byte> nonce = stackalloc byte[8]; // uint64
        BinaryPrimitives.WriteUInt64BigEndian(nonce, sequenceNumber);
        _umac.AppendData(data);
        _umac.GetTagAndReset(nonce, tag);
    }

    public override void Dispose() => _umac.Dispose();
}
#endif

#if ONECRYPTO_AES_CTR
/// <summary>AES in SDCTR mode (RFC 4344 §4).</summary>
internal sealed class CtrCipher(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv) : PacketCipher
{
    private readonly AesCtr _ctr = new(key, iv);

    public override int BlockSize => 16;

    public override void Transform(Span<byte> data) => _ctr.Transform(data, data);

    public override void Dispose() => _ctr.Dispose();
}
#endif

/// <summary>CBC, for old peers only (RFC 4253 §6.3): the chaining value carries over from one packet to the next.</summary>
internal sealed class CbcCipher : PacketCipher
{
    private readonly SymmetricAlgorithm _algorithm;
    private readonly ICryptoTransform _transform;

    // The platform transform works on arrays, so data passes through a fixed buffer.
    private readonly byte[] _buffer = new byte[4096];

    public CbcCipher(SymmetricAlgorithm algorithm, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, bool encrypting)
    {
        _algorithm = algorithm;
        _algorithm.Mode = CipherMode.CBC;
        _algorithm.Padding = PaddingMode.None;
        byte[] keyCopy = key.ToArray();
        byte[] ivCopy = iv.ToArray();
        _transform = encrypting ? _algorithm.CreateEncryptor(keyCopy, ivCopy) : _algorithm.CreateDecryptor(keyCopy, ivCopy);
        CryptographicOperations.ZeroMemory(keyCopy);
        BlockSize = _algorithm.BlockSize / 8;
    }

    public override int BlockSize { get; }

    public override void Transform(Span<byte> data)
    {
        while (!data.IsEmpty)
        {
            int count = Math.Min(data.Length, _buffer.Length);
            data[..count].CopyTo(_buffer);
            _transform.TransformBlock(_buffer, 0, count, _buffer, 0);
            _buffer.AsSpan(0, count).CopyTo(data);
            data = data[count..];
        }
    }

    public override void Dispose()
    {
        _transform.Dispose();
        _algorithm.Dispose();
        CryptographicOperations.ZeroMemory(_buffer);
    }
}

/// <summary>A block or counter-mode cipher with a separate MAC, over the plaintext packet (RFC 4253 §6.4) or, encrypt-then-MAC,
/// over the clear length and the ciphertext (<c>PROTOCOL</c> §1.5).</summary>
internal sealed class MacProtector(PacketCipher cipher, PacketMac mac, bool encryptThenMac) : PacketProtector
{
    public override int TagLength => mac.TagLength;

    public override bool HidesLengthFailures => !encryptThenMac && cipher is CbcCipher;

    public override int BlockSize => Math.Max(cipher.BlockSize, 8);

    public override bool LengthIsSeparate => encryptThenMac;

    public override int LengthPrefixSize => encryptThenMac ? 4 : cipher.BlockSize;

    public override uint OpenLength(uint sequenceNumber, Span<byte> prefix)
    {
        if (!encryptThenMac)
        {
            cipher.Transform(prefix[..cipher.BlockSize]);
        }

        return BinaryPrimitives.ReadUInt32BigEndian(prefix);
    }

    public override bool Open(uint sequenceNumber, Span<byte> packet)
    {
        Span<byte> data = packet[..^TagLength];
        Span<byte> expected = stackalloc byte[64]; // the longest tag
        expected = expected[..TagLength];
        if (encryptThenMac)
        {
            // Nothing is decrypted until the ciphertext is known to be authentic.
            mac.Compute(sequenceNumber, data, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, packet[^TagLength..]))
            {
                return false;
            }

            cipher.Transform(data[4..]);
            return true;
        }

        cipher.Transform(data[cipher.BlockSize..]);
        mac.Compute(sequenceNumber, data, expected);
        return CryptographicOperations.FixedTimeEquals(expected, packet[^TagLength..]);
    }

    public override void Seal(uint sequenceNumber, Span<byte> packet)
    {
        Span<byte> data = packet[..^TagLength];
        if (encryptThenMac)
        {
            cipher.Transform(data[4..]);
            mac.Compute(sequenceNumber, data, packet[^TagLength..]);
        }
        else
        {
            mac.Compute(sequenceNumber, data, packet[^TagLength..]);
            cipher.Transform(data);
        }
    }

    public override void Dispose()
    {
        cipher.Dispose();
        mac.Dispose();
    }
}

#if ONECRYPTO_CHACHA20_POLY1305
/// <summary><c>chacha20-poly1305@openssh.com</c> (draft-ietf-sshm-chacha20-poly1305 §6): the first 256 bits of key encrypt the
/// packet, the second encrypt the length; the sequence number is the nonce; block 0 of the first gives the Poly1305 key.</summary>
internal sealed class ChaCha20Poly1305Protector : PacketProtector
{
    private readonly ChaCha20 _main;
    private readonly ChaCha20 _header;
    private readonly Poly1305 _poly = new();

    public ChaCha20Poly1305Protector(ReadOnlySpan<byte> key)
    {
        _main = new ChaCha20(key[..32]);
        _header = new ChaCha20(key[32..64]);
    }

    public override int TagLength => Poly1305.TagSize;

    public override int BlockSize => 8;

    public override bool LengthIsSeparate => true;

    public override int LengthPrefixSize => 4;

    public override uint OpenLength(uint sequenceNumber, Span<byte> prefix)
    {
        // The length bytes stay encrypted in the buffer: the tag covers the ciphertext.
        Span<byte> length = stackalloc byte[4]; // uint32
        CryptLength(sequenceNumber, prefix[..4], length);
        return BinaryPrimitives.ReadUInt32BigEndian(length);
    }

    public override bool Open(uint sequenceNumber, Span<byte> packet)
    {
        Span<byte> data = packet[..^Poly1305.TagSize];
        Start(sequenceNumber);
        _poly.AppendData(data);
        if (!_poly.VerifyTagAndReset(packet[^Poly1305.TagSize..]))
        {
            return false;
        }

        _main.Transform(data[4..], data[4..]);
        return true;
    }

    public override void Seal(uint sequenceNumber, Span<byte> packet)
    {
        Span<byte> data = packet[..^Poly1305.TagSize];
        CryptLength(sequenceNumber, data[..4], data[..4]);
        Start(sequenceNumber);
        _main.Transform(data[4..], data[4..]);
        _poly.AppendData(data);
        _poly.GetTagAndReset(packet[^Poly1305.TagSize..]);
    }

    public override void Dispose()
    {
        _main.Dispose();
        _header.Dispose();
        _poly.Dispose();
    }

    private void CryptLength(uint sequenceNumber, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> nonce = stackalloc byte[8]; // uint64
        BinaryPrimitives.WriteUInt64BigEndian(nonce, sequenceNumber);
        _header.SetNonce(nonce);
        _header.Transform(input, output);
    }

    // Keys Poly1305 from block 0 and leaves the main cipher at block 1.
    private void Start(uint sequenceNumber)
    {
        Span<byte> nonce = stackalloc byte[8]; // uint64
        BinaryPrimitives.WriteUInt64BigEndian(nonce, sequenceNumber);
        _main.SetNonce(nonce);
        Span<byte> key = stackalloc byte[Poly1305.KeySize]; // 32 bytes
        key.Clear();
        _main.Transform(key, key);
        _poly.SetKey(key);
        CryptographicOperations.ZeroMemory(key);
        _main.SetNonce(nonce, 1);
    }
}
#endif
