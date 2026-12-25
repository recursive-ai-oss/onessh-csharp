using System.Collections.Immutable;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Keys.Pkcs11;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol.Authentication;

namespace RecursiveAI.OneSsh.Client;

/// <summary>One way a client can prove who it is.</summary>
public abstract class SshCredential
{
    private protected SshCredential()
    {
    }

    /// <summary>The authentication method it uses.</summary>
    public abstract string Method { get; }

    /// <summary>A password known now. It is copied into memory the credential holds.</summary>
    public static SshPasswordCredential Password(ReadOnlySpan<char> password)
    {
        var bytes = new byte[Encoding.UTF8.GetByteCount(password)];
        Encoding.UTF8.GetBytes(password, bytes);
        return new SshPasswordCredential(_ => ValueTask.FromResult((byte[])bytes.Clone()));
    }

    /// <summary>A public key credential for the private key file at <paramref name="path"/> (the OpenSSH format or PEM; see
    /// <see cref="SshKeyFile"/>), used as written: <c>~</c> is not expanded and no file beside it is read. The key is opened now.
    /// Dispose the credential, when the last connection that uses it has logged in, to dispose the key.</summary>
    /// <param name="path">The key file.</param>
    /// <param name="passphrase">The passphrase of an encrypted file.</param>
    /// <param name="certificate">A user certificate for the key, or null.</param>
    /// <exception cref="IOException">The file cannot be read.</exception>
    /// <exception cref="SshParseException">The file is not a private key.</exception>
    /// <exception cref="RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException">The passphrase is missing or wrong, or the file is
    /// damaged.</exception>
    /// <exception cref="NotSupportedException">The key's type or the file's form is not supported.</exception>
    public static SshPublicKeyCredential PrivateKeyFile(
        string path, ReadOnlySpan<char> passphrase = default, SshCertificate? certificate = null)
    {
        byte[] content = SshKeyFile.ReadAll(path);
        try
        {
            return PrivateKey(content, passphrase, certificate);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>A credential for the private key file at <paramref name="path"/> whose passphrase is asked for only when the
    /// server has accepted the public key. An OpenSSH-format file holds that key in the clear; for an encrypted PEM file it is
    /// read from <c>path.pub</c>, which <c>ssh-keygen -y -f path</c> writes. Disposal and errors are as for
    /// <see cref="PrivateKey(ReadOnlySpan{byte}, Func{CancellationToken, ValueTask{char[]}}, SshCertificate?)"/>. The callback must return its task
    /// at once, as for <see cref="PrivateKey(ReadOnlySpan{byte}, Func{CancellationToken, ValueTask{char[]}}, SshCertificate)"/>.</summary>
    public static SshPublicKeyCredential PrivateKeyFile(
        string path, Func<CancellationToken, ValueTask<char[]?>> passphrase, SshCertificate? certificate = null)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        return PrivateKeyFile(path, passphrase, certificate, PassphraseSigningKey.DefaultAttempts);
    }

    internal static SshPublicKeyCredential PrivateKeyFile(
        string path, Func<CancellationToken, ValueTask<char[]?>> passphrase, SshCertificate? certificate, int attempts)
    {
        byte[] content = SshKeyFile.ReadAll(path);
        try
        {
            return Deferred(KeyFile.Parse(content), passphrase, certificate, path + ".pub", attempts);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>As <see cref="PrivateKeyFile(string, ReadOnlySpan{char}, SshCertificate?)"/>, from the content of a key file.
    /// The caller owns, and should wipe, both spans; disposing the credential disposes the key.</summary>
    public static SshPublicKeyCredential PrivateKey(
        ReadOnlySpan<byte> keyFile, ReadOnlySpan<char> passphrase = default, SshCertificate? certificate = null)
    {
        ISigningKey key = SshKeyFile.Read(keyFile, passphrase);
        return new SshPublicKeyCredential(key, SshPublicKey.FromPublicKeyInfo(key.PublicKey), certificate) { OwnsKey = true };
    }

    /// <summary>A credential for the content of a key file whose passphrase is asked for only when the server has accepted the
    /// public key, which an OpenSSH-format file holds in the clear. The opened key is kept, so later connections do not ask
    /// again, until the credential is disposed.</summary>
    /// <param name="keyFile">The file's content, with an Ed25519, ECDSA, RSA or (for ssh-dss) DSA key. An unencrypted one is never asked about.</param>
    /// <param name="passphrase">Supplies the passphrase in an array that is wiped after use; null gives up. It is called again
    /// after a wrong one, three times in all. When it gives up or throws, the next credential is tried. The time it takes counts
    /// against <see cref="SshLimits.AuthenticationTimeout"/>. Return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</param>
    /// <param name="certificate">A user certificate for the key, or null.</param>
    /// <exception cref="SshParseException">The data is not a private key file.</exception>
    /// <exception cref="NotSupportedException">The key's type is not supported, or the file is encrypted PEM, which does not show
    /// its public key: give the passphrase itself, or use <c>PrivateKeyFile</c> with a <c>.pub</c> file beside it.</exception>
    public static SshPublicKeyCredential PrivateKey(
        ReadOnlySpan<byte> keyFile, Func<CancellationToken, ValueTask<char[]?>> passphrase, SshCertificate? certificate = null)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        return Deferred(KeyFile.Parse(keyFile), passphrase, certificate, publicKeyFile: null, PassphraseSigningKey.DefaultAttempts);
    }

    // Takes ownership of the file.
    private static SshPublicKeyCredential Deferred(
        KeyFile file, Func<CancellationToken, ValueTask<char[]?>> passphrase, SshCertificate? certificate, string? publicKeyFile,
        int attempts)
    {
        if (!file.IsEncrypted)
        {
            using (file)
            {
                ISigningKey key = file.Open(default);
                return new SshPublicKeyCredential(key, SshPublicKey.FromPublicKeyInfo(key.PublicKey), certificate) { OwnsKey = true };
            }
        }

        try
        {
            SshPublicKey publicKey = file.PublicKey ?? ReadPublicKeyFile(publicKeyFile)
                ?? throw new NotSupportedException("An encrypted PEM key does not show its public key. Give the passphrase itself, "
                    + "or write the public key beside the file: ssh-keygen -y -f <file> > <file>.pub");
            return publicKey.Type is SshKeyType.Rsa or SshKeyType.Ed25519 or SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521 or SshKeyType.Dsa
                ? new SshPublicKeyCredential(new PassphraseSigningKey(file, publicKey, passphrase, attempts), publicKey, certificate) { OwnsKey = true }
                : throw new NotSupportedException($"A {publicKey.TypeName} key file cannot sign here.");
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    private static SshPublicKey? ReadPublicKeyFile(string? path)
    {
        if (path is null || !File.Exists(path))
        {
            return null;
        }

        string[] fields = Encoding.UTF8.GetString(SshKeyFile.ReadAll(path)).Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        try
        {
            return fields.Length >= 2 ? SshPublicKey.Parse(Convert.FromBase64String(fields[1])) : null;
        }
        catch (Exception e) when (e is FormatException or SshParseException)
        {
            return null;
        }
    }

    /// <summary>One credential for each key and user certificate the ssh-agent holds, to put in
    /// <see cref="SshClientSettings.Credentials"/>: certificates first, then keys, each in the agent's order. The private keys stay
    /// in the agent, which is asked to sign only for a key the server accepts, and told which server it is for
    /// (<c>session-bind@openssh.com</c>), so that <c>ssh-add -h</c> restrictions hold. Security keys in the agent are left out. A server ends the connection after too many
    /// refused keys (OpenSSH's default is 6 attempts).</summary>
    /// <param name="agent">The agent. Give its <see cref="SshAgentOptions.SocketPath"/>: without one it reads
    /// <c>SSH_AUTH_SOCK</c>. Its <see cref="SshAgentOptions.OperationTimeout"/> bounds the listing, not the signature of a login:
    /// that has the agent client's default limit of 2 minutes, whatever this one says. The whole login is also held to
    /// <see cref="SshLimits.AuthenticationTimeout"/> and ends when the connect call is cancelled, also while the agent is being
    /// waited for. Once a signature times out, the other keys returned here are passed over at once.</param>
    /// <param name="cancellationToken">Cancels the listing.</param>
    /// <exception cref="AgentException">The agent is not there, refused, or answered badly.</exception>
    [UnsupportedOSPlatform("browser")]
    public static async Task<ImmutableArray<SshPublicKeyCredential>> AgentKeysAsync(
        SshAgentClient agent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(agent);
        var shared = new AgentSigningKey.Agent(agent);
        IReadOnlyList<SshAgentIdentity> identities = await agent.ListIdentitiesAsync(cancellationToken).ConfigureAwait(false);
        return [.. AgentSigningKey.Usable(identities).OrderBy(e => e.Certificate is null)
            .Select(e => new SshPublicKeyCredential(new AgentSigningKey(shared, e.Key), e.Key, e.Certificate))];
    }

    /// <summary>A credential for one key held by the ssh-agent. Nothing is asked of the agent until the server accepts the key;
    /// if it does not hold the key then, the next credential is tried.</summary>
    /// <param name="agent">The agent, as for <see cref="AgentKeysAsync"/>.</param>
    /// <param name="publicKey">The key: Ed25519, ECDSA or RSA.</param>
    /// <param name="certificate">A user certificate for the key, to log in with instead of the bare key, or null.</param>
    /// <exception cref="NotSupportedException">A key of another type.</exception>
    [UnsupportedOSPlatform("browser")]
    public static SshPublicKeyCredential AgentKey(SshAgentClient agent, SshPublicKey publicKey, SshCertificate? certificate = null)
    {
        ArgumentNullException.ThrowIfNull(agent);
        ArgumentNullException.ThrowIfNull(publicKey);
        return publicKey.Type is SshKeyType.Rsa or SshKeyType.Ed25519 or SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521
            ? new SshPublicKeyCredential(new AgentSigningKey(new AgentSigningKey.Agent(agent), publicKey), publicKey, certificate)
            : throw new NotSupportedException($"An ssh-agent cannot sign here with a {publicKey.TypeName} key.");
    }

    /// <summary>One credential for each key on the tokens of a PKCS #11 module, to put in
    /// <see cref="SshClientSettings.Credentials"/>. The private keys stay on the token. A token with certificates shows their
    /// keys without the PIN, which is asked for when the server accepts one; other tokens hide their keys until it is given, and
    /// ask at once. Dispose each <see cref="SshPublicKeyCredential.SigningKey"/>: the module is released with the last.</summary>
    /// <param name="modulePath">The module's library. It is native code and runs in this process.</param>
    /// <param name="pin">Given a token's label and whether one more wrong PIN locks it; null or empty gives up. The array is
    /// cleared after use. A PIN the token refuses is not tried again. Null never asks. A token with its own PIN pad needs a
    /// callback too, which is then not called. When it is asked during a login: return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</param>
    /// <param name="cancellationToken">Stops the reading.</param>
    /// <exception cref="Pkcs11ModuleException">The module cannot be loaded; on Windows, which the backend does not support, none
    /// can.</exception>
    /// <exception cref="Pkcs11PinException">A token needs a PIN and <paramref name="pin"/> is null, or one that hides its
    /// keys was not given its PIN or refused it.</exception>
    /// <exception cref="Pkcs11Exception">A token cannot be read.</exception>
    public static async Task<ImmutableArray<SshPublicKeyCredential>> Pkcs11KeysAsync(
        string modulePath, Func<string, bool, CancellationToken, ValueTask<char[]?>>? pin = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(modulePath);
        Pkcs11Pin? ask = pin is null ? null : new Pkcs11Pin(pin);
        return [.. await Pkcs11Credentials.LoadAsync(modulePath, ask, new Pkcs11Credentials.Refusals(), static _ => { }, strict: true,
            cancellationToken).ConfigureAwait(false)];
    }

    /// <summary>A key that signs: an in-memory or file key, an ssh-agent key, a PKCS #11 key, optionally with its certificate.
    /// The caller keeps and disposes the key.</summary>
    public static SshPublicKeyCredential Key(ISigningKey key, SshCertificate? certificate = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new SshPublicKeyCredential(key, SshPublicKey.FromPublicKeyInfo(key.PublicKey), certificate);
    }
}

/// <summary>Password authentication.</summary>
public sealed class SshPasswordCredential : SshCredential
{
    /// <summary>Asks <paramref name="provide"/> for the UTF-8 password when the server allows the method. The array returned is
    /// wiped after use. Return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</summary>
    public SshPasswordCredential(Func<CancellationToken, ValueTask<byte[]>> provide)
    {
        ArgumentNullException.ThrowIfNull(provide);
        Provide = provide;
    }

    /// <summary>Supplies the password.</summary>
    public Func<CancellationToken, ValueTask<byte[]>> Provide { get; }

    /// <summary>Supplies the old and new password when the server demands a change; null gives up.
    /// Return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</summary>
    public Func<string, CancellationToken, ValueTask<(byte[] Old, byte[] New)?>>? ChangePassword { get; init; }

    /// <inheritdoc/>
    public override string Method => "password";
}

/// <summary>Public key authentication.</summary>
public sealed class SshPublicKeyCredential : SshCredential, IDisposable
{
    /// <summary>For keys whose SSH public key cannot be derived from <c>ISigningKey.PublicKey</c>, such as security keys.</summary>
    public SshPublicKeyCredential(ISigningKey key, SshPublicKey publicKey, SshCertificate? certificate = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(publicKey);
        SigningKey = key;
        PublicKey = publicKey;
        Certificate = certificate;
    }

    /// <summary>The key that signs.</summary>
    public ISigningKey SigningKey { get; }

    // True when the credential made the key itself, from a file.
    internal bool OwnsKey { get; init; }

    /// <summary>Disposes the key of a credential made from a key file (<see cref="SshCredential.PrivateKeyFile(string, ReadOnlySpan{char}, SshCertificate?)"/>
    /// and its siblings). A key given to the constructor stays the caller's, and this does nothing.</summary>
    public void Dispose()
    {
        if (OwnsKey)
        {
            (SigningKey as IDisposable)?.Dispose();
        }
    }

    /// <summary>The public key.</summary>
    public SshPublicKey PublicKey { get; }

    /// <summary>The user certificate, or null.</summary>
    public SshCertificate? Certificate { get; }

    /// <summary>Signs for a <see cref="Protocol.SignatureRequired"/> and returns the SSH signature blob to give back.</summary>
    /// <param name="algorithm">The algorithm the event names.</param>
    /// <param name="data">The data the event carries.</param>
    /// <param name="cancellationToken">Cancels a signer that waits, such as an agent or a token.</param>
    /// <exception cref="NotSupportedException">The algorithm is unknown or the key cannot sign it (security keys cannot through
    /// this).</exception>
    public ValueTask<byte[]> SignAsync(string algorithm, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
        SshSignatures.SignAsync(SigningKey, algorithm, data, cancellationToken);

    /// <inheritdoc/>
    public override string Method => "publickey";
}

/// <summary>Keyboard-interactive authentication.</summary>
public sealed class SshKeyboardInteractiveCredential : SshCredential
{
    /// <summary>Answers prompts through <paramref name="respond"/> (name, instruction, prompts), one UTF-8 answer per prompt.
    /// Return the task at once: one that blocks first delays the login's time limit and cancellation, so do a blocking read with
    /// <c>Task.Run</c>.</summary>
    public SshKeyboardInteractiveCredential(Func<string, string, IReadOnlyList<SshPrompt>, CancellationToken, ValueTask<IReadOnlyList<byte[]>>> respond)
    {
        ArgumentNullException.ThrowIfNull(respond);
        Respond = respond;
    }

    /// <summary>Answers the prompts.</summary>
    public Func<string, string, IReadOnlyList<SshPrompt>, CancellationToken, ValueTask<IReadOnlyList<byte[]>>> Respond { get; }

    /// <inheritdoc/>
    public override string Method => "keyboard-interactive";
}

/// <summary>Host-based authentication: the client host's key vouches for the user.</summary>
public sealed class SshHostBasedCredential : SshCredential
{
    /// <summary>Creates the credential.</summary>
    public SshHostBasedCredential(SshPublicKeyCredential hostKey, string clientHostName, string clientUserName)
    {
        ArgumentNullException.ThrowIfNull(hostKey);
        ArgumentException.ThrowIfNullOrEmpty(clientHostName);
        ArgumentException.ThrowIfNullOrEmpty(clientUserName);
        HostKey = hostKey;
        ClientHostName = clientHostName;
        ClientUserName = clientUserName;
    }

    /// <summary>The client host's key.</summary>
    public SshPublicKeyCredential HostKey { get; }

    /// <summary>The client host's name.</summary>
    public string ClientHostName { get; }

    /// <summary>The user on the client host.</summary>
    public string ClientUserName { get; }

    // HostbasedAcceptedAlgorithms; default for the connection's public key algorithms.
    internal ImmutableArray<string> Algorithms { get; init; }

    /// <inheritdoc/>
    public override string Method => "hostbased";
}

/// <summary><c>gssapi-with-mic</c> (RFC 4462 §3): Kerberos login with the ticket the process already holds, from <c>kinit</c> or
/// the system's sign-in. Only Kerberos 5 is used, never NTLM or SPNEGO.</summary>
/// <remarks>Works on Windows, macOS and Linux; Linux loads <c>libgssapi_krb5.so.2</c> when first used. When there is no ticket, the
/// realm or service is unknown, or the system cannot do it, the next credential is tried and the reason is added to the
/// <see cref="SshAuthenticationException"/> should all fail. The system's Kerberos library may resolve the server's name through
/// DNS before asking for a ticket (<c>dns_canonicalize_hostname</c> in <c>krb5.conf</c>).</remarks>
public sealed class SshGssapiCredential : SshCredential
{
    /// <summary>The service principal to ask a ticket for; null (default) uses <c>host/&lt;SshClientSettings.Host&gt;</c>, which
    /// needs a host name: with an IP address the credential is passed over.</summary>
    public string? TargetName { get; init; }

    /// <summary>Forwards your ticket-granting ticket to the server (<c>GSSAPIDelegateCredentials</c>), which can then act as you
    /// anywhere your ticket is good. Default false. It needs a forwardable ticket.</summary>
    public bool DelegateCredentials { get; init; }

    /// <inheritdoc/>
    public override string Method => "gssapi-with-mic";
}
