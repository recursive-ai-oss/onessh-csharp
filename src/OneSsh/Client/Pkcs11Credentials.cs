using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Pkcs11;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Asks for the PIN of a token: its label, and whether one more wrong PIN locks it. Null or empty gives up. The array is
/// cleared after use.</summary>
internal delegate ValueTask<char[]?> Pkcs11Pin(string token, bool lastTry, CancellationToken cancellationToken);

/// <summary>The keys of the tokens a PKCS #11 module reaches, as credentials.</summary>
/// <remarks>A token with certificates shows their public keys without a PIN, so it is asked for only when the server accepts one
/// of them. Private key objects are hidden until the PIN is given, so a token with no certificate asks for it before anything can
/// be offered. A PIN the token refuses is never tried again: tokens lock.</remarks>
internal static class Pkcs11Credentials
{
    /// <summary>The tokens whose PIN was refused or not given, shared by the hops of one connection.</summary>
    internal sealed class Refusals
    {
        private readonly HashSet<string> _tokens = [];

        public bool Contains(string token)
        {
            lock (_tokens)
            {
                return _tokens.Contains(token);
            }
        }

        public void Add(string token)
        {
            lock (_tokens)
            {
                _tokens.Add(token);
            }
        }
    }

    // The module stays loaded, and its sessions open, until the last key that came from it is disposed.
    private sealed class Loaded(Pkcs11Module module)
    {
        private readonly List<IDisposable> _owned = [module];
        private int _uses = 1;

        public void Own(IDisposable owned) => _owned.Add(owned);

        public void Use() => Interlocked.Increment(ref _uses);

        public void Release()
        {
            if (Interlocked.Decrement(ref _uses) == 0)
            {
                // Last owned first: the module outlives what was opened through it.
                for (int i = _owned.Count - 1; i >= 0; i--)
                {
                    _owned[i].Dispose();
                }
            }
        }
    }

    private sealed class Token(Pkcs11Session session, string label, string identity, Pkcs11Pin? pin, Refusals refusals, Action<string> note)
        : IDisposable
    {
        private readonly SemaphoreSlim _gate = new(1, 1);

        public Pkcs11Session Session => session;

        public string Label => label;

        public void Note(string text) => note(text);

        public void Dispose() => _gate.Dispose();

        public async ValueTask LoginAsync(CancellationToken cancellationToken)
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                Pkcs11TokenInfo info = session.Slot.GetTokenInfo();
                if (!info.LoginRequired || session.IsLoggedIn)
                {
                    return;
                }

                if (refusals.Contains(identity))
                {
                    throw new Pkcs11PinException($"The PIN of token '{label}' was not accepted before and is not tried again.");
                }

                if (info.UserPinLocked)
                {
                    Refuse($"The PIN of token '{label}' is locked; unblock it with the token's own tools.");
                }

                if (pin is null)
                {
                    Refuse($"Token '{label}' needs its PIN and there is nothing to ask for it with.");
                }

                try
                {
                    if (info.ProtectedAuthenticationPath)
                    {
                        // The token's own pad or prompt takes the PIN.
                        await Task.Run(session.LoginProtectedAuthenticationPath, CancellationToken.None)
                            .WaitAsync(cancellationToken).ConfigureAwait(false);
                        return;
                    }

                    char[]? typed = await pin!(label, info.UserPinFinalTry, cancellationToken).ConfigureAwait(false);
                    if (typed is null || typed.Length == 0)
                    {
                        Refuse($"No PIN was given for token '{label}'.");
                    }

                    try
                    {
                        session.Login(typed);
                    }
                    finally
                    {
                        Array.Clear(typed!);
                    }
                }
                catch (Pkcs11PinException ex) when (!refusals.Contains(identity))
                {
                    Refuse($"The PIN for token '{label}' was refused ({ex.Message}); it is not tried again, so connect again with the right one.");
                }
            }
            finally
            {
                _gate.Release();
            }
        }

        [System.Diagnostics.CodeAnalysis.DoesNotReturn]
        private void Refuse(string why)
        {
            refusals.Add(identity);
            note(why);
            throw new Pkcs11PinException(why);
        }
    }

    private sealed class TokenKey(Loaded loaded, Token token, SshPublicKey key, Pkcs11KeyInfo? found, Pkcs11CertificateInfo? certificate)
        : ISigningKey, IDisposable
    {
        private ISigningKey? _opened;
        private int _disposed;

        public PublicKeyInfo PublicKey { get; } = key.ToPublicKeyInfo();

        public KeyCapabilities Capabilities => KeyCapabilities.Sign;

        public SignatureSpec DefaultSpec => key.Type == SshKeyType.Rsa
            ? SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512)
            : SignatureSpec.DefaultFor(PublicKey);

        public bool Supports(SignatureSpec spec) =>
            key.Type == SshKeyType.Rsa ? spec.Kind == SignatureKind.RsaPkcs1 : spec.Kind == DefaultSpec.Kind;

        public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, SignatureSpec spec, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            await token.LoginAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _opened ??= Open();
                return await _opened.SignAsync(data, spec, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is Pkcs11Exception or NotSupportedException)
            {
                token.Note($"Token '{token.Label}' could not sign with {key.Fingerprint}: {ex.Message}");
                throw;
            }
        }

        private ISigningKey Open()
        {
            string label = found?.Label ?? certificate!.Label;
            ReadOnlyMemory<byte> id = found?.Id ?? certificate!.Id;
            // The label of a certificate need not be its key's; the ID is what ties them.
            return token.Session.OpenKey(id.IsEmpty ? label : null, id.Span, PublicKey) as ISigningKey
                ?? throw new NotSupportedException("The token's key cannot sign.");
        }

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec) => SignAsync(data.ToArray(), spec).AsTask().GetAwaiter().GetResult();

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("Only whole messages are signed.");

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                loaded.Release();
            }
        }
    }

    /// <summary>One credential for each key that can sign, token by token. The caller disposes each signing key.</summary>
    /// <param name="provider">The module's path.</param>
    /// <param name="pin">Asks for a PIN; null never asks, which also leaves a token's own PIN pad alone.</param>
    /// <param name="refusals">The tokens not to ask about again.</param>
    /// <param name="note">Told why a token or key was left out, also later when one cannot sign.</param>
    /// <param name="strict">Throw what is wrong with the module or a token instead of noting it and going on.</param>
    /// <param name="cancellationToken">Stops the reading.</param>
    public static async Task<List<SshPublicKeyCredential>> LoadAsync(
        string provider, Pkcs11Pin? pin, Refusals refusals, Action<string> note, bool strict, CancellationToken cancellationToken)
    {
        var result = new List<SshPublicKeyCredential>();
        Pkcs11Module module;
        try
        {
            module = Pkcs11Module.Load(provider);
        }
        catch (Pkcs11Exception ex) when (!strict)
        {
            note($"The PKCS#11 provider {provider} could not be loaded: {ex.Message}");
            return result;
        }

        var loaded = new Loaded(module);
        bool done = false;
        try
        {
            IReadOnlyList<Pkcs11Slot> slots;
            try
            {
                slots = module.GetSlots();
            }
            catch (Pkcs11Exception ex) when (!strict)
            {
                note($"The PKCS#11 provider {provider} could not list its tokens: {ex.Message}");
                slots = [];
            }

            if (slots.Count == 0)
            {
                note($"The PKCS#11 provider {provider} found no token; insert or configure one.");
            }

            var offered = new HashSet<SshPublicKey>();
            foreach (Pkcs11Slot slot in slots)
            {
                try
                {
                    await AddSlotAsync(loaded, slot, pin, refusals, note, strict, offered, result, cancellationToken).ConfigureAwait(false);
                }
                catch (Pkcs11Exception ex) when (!strict)
                {
                    // A refused PIN has said why itself.
                    if (ex is not Pkcs11PinException)
                    {
                        note($"A token of {provider} could not be read: {ex.Message}");
                    }
                }
            }

            done = true;
            return result;
        }
        finally
        {
            if (!done)
            {
                foreach (SshPublicKeyCredential credential in result)
                {
                    (credential.SigningKey as IDisposable)?.Dispose();
                }
            }

            loaded.Release();
        }
    }

    private static async Task AddSlotAsync(
        Loaded loaded, Pkcs11Slot slot, Pkcs11Pin? pin, Refusals refusals, Action<string> note, bool strict, HashSet<SshPublicKey> offered,
        List<SshPublicKeyCredential> result, CancellationToken cancellationToken)
    {
        Pkcs11TokenInfo info = slot.GetTokenInfo();
        if (!info.Initialized)
        {
            return;
        }

        Pkcs11Session session = slot.OpenSession();
        var token = new Token(session, info.Label, $"{info.Manufacturer}/{info.Model}/{info.SerialNumber}", pin, refusals, note);
        loaded.Own(token);

        void Add(SshPublicKey key, Pkcs11KeyInfo? found, Pkcs11CertificateInfo? certificate)
        {
            if (offered.Add(key))
            {
                loaded.Use();
                result.Add(new SshPublicKeyCredential(new TokenKey(loaded, token, key, found, certificate), key));
            }
        }

        if (info.LoginRequired && !session.IsLoggedIn)
        {
            var certificates = session.FindCertificates()
                .Where(c => c.Certificate.BasicConstraints is not { IsCA: true })
                .Select(c => (Info: c, Key: Usable(() => c.Certificate.PublicKey)))
                .Where(c => c.Key is not null)
                .ToList();
            if (certificates.Count > 0)
            {
                if (pin is null)
                {
                    string why = $"Token '{info.Label}' needs its PIN and there is nothing to ask for it with.";
                    note(why);
                    if (strict)
                    {
                        throw new Pkcs11PinException(why);
                    }

                    return;
                }

                foreach (var (certificate, key) in certificates)
                {
                    Add(key!, null, certificate);
                }

                return;
            }

            // Nothing shows which keys there are until the PIN is given.
            await token.LoginAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (Pkcs11KeyInfo found in session.FindPrivateKeys())
        {
            if (found.KeyType is Pkcs11KeyType.Other or Pkcs11KeyType.MontgomeryCurve || (found.Label.Length == 0 && found.Id.IsEmpty))
            {
                continue;
            }

            try
            {
                Pkcs11Key opened = session.OpenKey(found.Label.Length > 0 ? found.Label : null, found.Id.Span);
                if (opened.Capabilities.HasFlag(KeyCapabilities.Sign) && Usable(() => opened.PublicKey) is { } key)
                {
                    Add(key, found, null);
                }
            }
            catch (Pkcs11KeyException ex)
            {
                note($"A key of token '{info.Label}' was left out: {ex.Message}");
            }
        }
    }

    // Null for a key SSH has no signature for here.
    private static SshPublicKey? Usable(Func<PublicKeyInfo> publicKey)
    {
        try
        {
            SshPublicKey key = SshPublicKey.FromPublicKeyInfo(publicKey());
            return key.Type is SshKeyType.Rsa or SshKeyType.Ed25519 or SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521
                ? key
                : null;
        }
        catch (Exception ex) when (ex is NotSupportedException or ArgumentException or CryptographicException or SshParseException)
        {
            return null;
        }
    }
}
