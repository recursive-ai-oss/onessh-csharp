using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh;

/// <summary>A private key file that has been recognised and not yet opened: the OpenSSH format, or PEM (PKCS #1, PKCS #8 and
/// SEC 1, encrypted or not). It holds a copy of the file, which disposal wipes.</summary>
internal sealed class KeyFile : IDisposable
{
    internal const int MaxBytes = 64 * 1024;

    // The file says how much work opening it takes, so that is bounded. Scrypt's own default bound allows eight times more, about
    // 20 seconds and 1 GiB; this one still opens N = 2^20, r = 8, p = 1, a setting advised for files. The bcrypt and PBKDF2
    // bounds are the library's defaults.
    internal static readonly PkcsLimits Limits = new() { Kdf = new KdfLimits { MaxScryptWork = 1L << 23 } };

    private readonly SshPrivateKey? _openSsh;
    private readonly byte[] _pem;
    private readonly string _label;
    private readonly bool _legacyEncryption;

    private KeyFile(SshPrivateKey openSsh)
    {
        _openSsh = openSsh;
        _pem = [];
        _label = "";
        IsEncrypted = openSsh.IsEncrypted;
        PublicKey = openSsh.PublicKey;
    }

    private KeyFile(byte[] pem, string label, bool legacyEncryption)
    {
        _pem = pem;
        _label = label;
        _legacyEncryption = legacyEncryption;
        IsEncrypted = legacyEncryption || label == "ENCRYPTED PRIVATE KEY";
    }

    public bool IsEncrypted { get; }

    /// <summary>The public key the file shows without being opened: null for PEM, which holds none in the clear.</summary>
    public SshPublicKey? PublicKey { get; }

    /// <exception cref="SshParseException">The data is not a private key file.</exception>
    /// <exception cref="NotSupportedException">A form that cannot be read; the message says how to convert it.</exception>
    public static KeyFile Parse(ReadOnlySpan<byte> content)
    {
        if (content.Length > MaxBytes)
        {
            throw Malformed("the data is too large to be a key");
        }

        // The text and the decoded file may hold the key, so both are decoded into buffers that are wiped.
        var text = new char[Encoding.UTF8.GetCharCount(content)];
        byte[]? binary = null;
        try
        {
            Encoding.UTF8.GetChars(content, text);
            ReadOnlySpan<char> rest = text;

            // PuTTY's own format, and ssh.com's (RFC 4716 markers, four dashes), are not read; puttygen converts both.
            if (rest.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
            {
                throw Foreign("a PuTTY (.ppk)");
            }

            if (rest.StartsWith("---- BEGIN SSH2 ", StringComparison.Ordinal) && FirstLine(rest).EndsWith("PRIVATE KEY ----"))
            {
                throw Foreign("an ssh.com");
            }

            // "openssl ecparam -genkey" writes the curve in a block of its own before the key.
            while (true)
            {
                int begin = rest.IndexOf("-----BEGIN ");
                if (begin < 0)
                {
                    throw Malformed("there is no private key block");
                }

                rest = rest[(begin + 11)..];
                int end = rest.IndexOf("-----");
                ReadOnlySpan<char> label = end < 0 ? default : rest[..end];
                if (!label.EndsWith("PRIVATE KEY"))
                {
                    continue;
                }

                // RFC 1421 headers, as OpenSSL writes them for an encrypted PKCS #1 or SEC 1 key.
                if (rest.Contains("Proc-Type:", StringComparison.Ordinal) && rest.Contains("ENCRYPTED", StringComparison.Ordinal))
                {
                    return label is "RSA PRIVATE KEY" or "EC PRIVATE KEY" or "DSA PRIVATE KEY"
                        ? new KeyFile(content.ToArray(), label.ToString(), legacyEncryption: true)
                        : throw Unreadable();
                }

                if (label is not ("OPENSSH PRIVATE KEY" or "PRIVATE KEY" or "ENCRYPTED PRIVATE KEY" or "RSA PRIVATE KEY" or "EC PRIVATE KEY" or "DSA PRIVATE KEY"))
                {
                    throw Unreadable();
                }

                if (!PemEncoding.TryFind(text.AsSpan()[(text.Length - rest.Length - 11)..], out PemFields pem))
                {
                    throw Malformed("the PEM block is damaged");
                }

                binary = new byte[pem.DecodedDataLength];
                if (!Convert.TryFromBase64Chars(text.AsSpan()[(text.Length - rest.Length - 11)..][pem.Base64Data], binary, out int length)
                    || length != binary.Length)
                {
                    throw Malformed("the base64 is malformed");
                }

                if (label is "OPENSSH PRIVATE KEY")
                {
                    return new KeyFile(SshPrivateKey.Parse(binary));
                }

                var file = new KeyFile(binary, label.ToString(), legacyEncryption: false);
                binary = null;
                return file;
            }
        }
        finally
        {
            Array.Clear(text);
            CryptographicOperations.ZeroMemory(binary);
        }
    }

    /// <summary>Opens the key; the caller disposes it.</summary>
    /// <exception cref="PkcsPasswordException">The passphrase is missing or wrong, or the file is damaged.</exception>
    /// <exception cref="NotSupportedException">The file's form is not supported, or it asks for more work than is allowed.</exception>
    public ISigningKey Open(ReadOnlySpan<char> passphrase)
    {
        try
        {
            if (_openSsh is not null)
            {
                using SshPrivateKeyContents contents = _openSsh.Open(passphrase);
                return ToSigningKey(contents.PrivateKey
                    ?? throw new NotSupportedException("A security key signs on the device; its key file holds no private key."));
            }

            using PrivateKeyInfo info = Decode(passphrase);
            return ToSigningKey(info);
        }
        catch (PkcsPasswordException e) when (e.Status == PkcsStatus.LimitExceeded)
        {
            const string Refused = "This key file is refused because opening it would take more work than is allowed: ";
            throw new NotSupportedException(_openSsh is not null
                ? Refused + "more than 4096 bcrypt rounds. Encrypt the key again with fewer: ssh-keygen -p -a 100 -f <file>"
                : Refused + "more than 5,000,000 PBKDF2 iterations, or a scrypt N*r*p over 2^23. Encrypt the key again at a lower "
                    + "setting with the program that wrote it.", e);
        }
        catch (PkcsPasswordException e) when (e.Status == PkcsStatus.UnsupportedAlgorithm)
        {
            throw Unreadable(e);
        }
        catch (PkcsParseException e)
        {
            throw new SshParseException("private key", SshError.InvalidValue, e.Message);
        }
        catch (CryptographicException e) when (e is not PkcsPasswordException)
        {
            throw Unreadable(e);
        }
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_pem);

    private PrivateKeyInfo Decode(ReadOnlySpan<char> passphrase)
    {
        if (_legacyEncryption)
        {
            // The library reads this form from a string only; the string holds the encrypted file.
            return PrivateKeyPem.Parse(Encoding.UTF8.GetString(_pem), passphrase);
        }

        return _label switch
        {
            "PRIVATE KEY" => PrivateKeyInfo.Parse(_pem),
            "ENCRYPTED PRIVATE KEY" => Decrypt(passphrase),
            "RSA PRIVATE KEY" => PrivateKeyInfo.FromRsaPrivateKey(_pem),
            "DSA PRIVATE KEY" => PrivateKeyInfo.FromDsaPrivateKey(_pem),
            _ => PrivateKeyInfo.FromEcPrivateKey(_pem),
        };
    }

    // A file may be encrypted with an empty passphrase, so it is tried. When that does not open it, a passphrase is what is
    // missing, as for the other encrypted forms.
    private PrivateKeyInfo Decrypt(ReadOnlySpan<char> passphrase)
    {
        EncryptedPrivateKeyInfo encrypted = EncryptedPrivateKeyInfo.Parse(_pem, Limits);
        try
        {
            return encrypted.Decrypt(passphrase);
        }
        catch (PkcsPasswordException e) when (passphrase.IsEmpty && e.Status == PkcsStatus.WrongPasswordOrCorrupt)
        {
            throw new PkcsPasswordException(PkcsStatus.PasswordRequired);
        }
    }

    private static ReadOnlySpan<char> FirstLine(ReadOnlySpan<char> text)
    {
        int end = text.IndexOfAny('\r', '\n');
        return end < 0 ? text : text[..end];
    }

    private static NotSupportedException Foreign(string kind) => new(
        $"This is {kind} private key file, which cannot be read. Convert it with: puttygen <file> -O private-openssh -o <new file>");

    private static ISigningKey ToSigningKey(PrivateKeyInfo info)
    {
        // The key type of ssh-dss (RFC 3279 §2.3.2). Only the ssh-dss algorithm, which is off by default, uses such a key.
        ISigningKey key = info.Algorithm.Oid == "1.2.840.10040.4.1" ? new DsaSigningKey(info) : info.KeyAlgorithm switch
        {
            KeyAlgorithm.Rsa => PrivateKey.FromRsa(info.ToRsa(), ownsKey: true),
            KeyAlgorithm.EllipticCurve => PrivateKey.FromECDsa(info.ToECDsa(), ownsKey: true),
            KeyAlgorithm.Ed25519 => PrivateKey.FromEd25519(info.ToEd25519(), ownsKey: true),
            _ => throw new NotSupportedException("Only Ed25519, ECDSA, RSA and DSA keys can sign here."),
        };
        try
        {
            // A curve SSH has no name for would fail much later.
            _ = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
            return key;
        }
        catch (Exception e)
        {
            (key as IDisposable)?.Dispose();
            throw new NotSupportedException("SSH has no key type for this private key.", e);
        }
    }

    private static SshParseException Malformed(string why) => new("private key", SshError.InvalidValue, why);

    private static NotSupportedException Unreadable(Exception? inner = null) => new(
        "This form of private key file cannot be read. Rewrite it in the OpenSSH format with: ssh-keygen -p -f <file>. If ssh-keygen "
        + "says the passphrase is wrong, the key is probably encrypted with single DES; convert it with: "
        + "openssl pkey -provider legacy -provider default -aes256 -in <file> -out <new file>", inner);
}
