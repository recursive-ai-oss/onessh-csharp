using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneSsh;

/// <summary>Reads private keys: the OpenSSH format, and PEM as <c>ssh-keygen -m PEM</c>, <c>-m PKCS8</c> and OpenSSL write it
/// (PKCS #1, PKCS #8 and SEC 1, encrypted or not), holding an Ed25519, ECDSA, RSA or (for ssh-dss) DSA key. PuTTY files are not read. For a client
/// login use <see cref="Client.SshCredential.PrivateKeyFile(string, ReadOnlySpan{char}, RecursiveAI.OneCrypto.Wire.Ssh.SshCertificate?)"/>,
/// for a server <see cref="Server.SshHostKey.FromFile"/>. Neither call here looks at the file's permissions.</summary>
/// <remarks>Opening an encrypted key costs what its file asks for, up to about half a minute of one core (and about 1 GiB of
/// memory for scrypt), and nothing cancels it. Do not open a file from a stranger with its passphrase on a request thread. A file
/// asking for more than 4096 bcrypt rounds, 5,000,000 PBKDF2 iterations or a scrypt N*r*p of 2^23 is refused.</remarks>
public static class SshKeyFile
{
    /// <summary>Reads and opens the key in the file at <paramref name="path"/>, used as written (<c>~</c> is not expanded). The
    /// caller disposes the key. A file over 64 KiB is refused.</summary>
    /// <exception cref="IOException">The file cannot be read.</exception>
    /// <exception cref="RecursiveAI.OneCrypto.Wire.Ssh.SshParseException">The file is not a private key.</exception>
    /// <exception cref="RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException">The passphrase is missing or wrong, or the file is
    /// damaged.</exception>
    /// <exception cref="NotSupportedException">The key's type or the file's form is not supported, or the file asks for more work
    /// than is allowed; the message names the conversion command where there is one.</exception>
    public static ISigningKey Load(string path, ReadOnlySpan<char> passphrase = default)
    {
        byte[] content = ReadAll(path);
        try
        {
            return Read(content, passphrase);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>As <see cref="Load"/>, from the content of a key file. The caller owns, and should wipe, both spans.</summary>
    public static ISigningKey Read(ReadOnlySpan<byte> keyFile, ReadOnlySpan<char> passphrase = default)
    {
        using KeyFile file = KeyFile.Parse(keyFile);
        return file.Open(passphrase);
    }

    // Bounded before it is read: a path may name a device or a huge file.
    internal static byte[] ReadAll(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1);
        var buffer = new byte[KeyFile.MaxBytes + 1];
        try
        {
            int length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return buffer.AsSpan(0, length).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
