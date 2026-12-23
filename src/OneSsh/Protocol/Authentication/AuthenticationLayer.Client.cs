using RecursiveAI.OneSsh.Algorithms;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Gssapi;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol.Authentication;

// The client's side: "none" first to learn the methods, then each credential once, in the caller's order.
internal sealed partial class AuthenticationLayer
{
    // A server drives these exchanges, so each has an end.
    private const int MaxServerRounds = 64;
    private const int MaxBanners = 64;
    private const int MaxBannerCharacters = 64 * 1024;

    private readonly bool[] _used;
    private readonly Queue<string> _candidates = new();
    private readonly List<string> _tried = [];
    private IReadOnlyList<string> _serverMethods = [];
    private SshCredential? _credential;
    private Sent _sent;
    private Decision _decision;
    private PublicKeyAuthMethod? _publicKey;
    private HostBasedAuthMethod? _hostBased;
    private int _rounds;
    private int _promptCount;
    private int _banners;
    private int _bannerCharacters;
    private readonly List<string> _hints = [];
    private int _gssapiRounds;

    /// <summary>The request the server has not answered yet.</summary>
    private enum Sent
    {
        Nothing,
        None,
        KeyQuery,
        Signed,
        Password,
        KeyboardInteractive,

        /// <summary>gssapi-with-mic: the request, then tokens both ways, then the MIC.</summary>
        Gssapi,
        GssapiToken,
        GssapiMic,
    }

    /// <summary>What the caller has been asked for.</summary>
    private enum Decision
    {
        None,
        Password,
        NewPassword,
        Prompts,
        Signature,
        GssapiStep,
    }

    private SshClientEngineOptions Client => (SshClientEngineOptions)Options;

    public void ProvideSignature(ReadOnlySpan<byte> signatureBlob)
    {
        Expect(Decision.Signature);
        string algorithm = _publicKey?.Algorithm ?? _hostBased!.Algorithm;

        // A signer that answers with another algorithm (an old agent ignoring the SHA-2 flags, say) cannot be used.
        if (!HasAlgorithm(signatureBlob, SshSignatures.BaseAlgorithm(algorithm)))
        {
            SkipCredential();
            return;
        }

        _decision = Decision.None;
        if (_publicKey is { } publicKey)
        {
            Send(Sent.Signed, publicKey with { Signature = signatureBlob.ToArray() });
        }
        else
        {
            Send(Sent.Signed, _hostBased! with { Signature = signatureBlob.ToArray() });
        }

        Host.ResumeInput();
    }

    public void ProvidePassword(ReadOnlySpan<byte> password)
    {
        Expect(Decision.Password);
        var method = new PasswordAuthMethod(password.ToArray());
        SendPassword(method);
    }

    public void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword)
    {
        Expect(Decision.NewPassword);
        var method = new PasswordAuthMethod(oldPassword.ToArray(), newPassword.ToArray());
        SendPassword(method);
    }

    public void RespondToPrompts(IReadOnlyList<byte[]> responses)
    {
        ArgumentNullException.ThrowIfNull(responses);
        var message = new UserAuthInfoResponseMessage(responses);
        try
        {
            Expect(Decision.Prompts);
            if (responses.Count != _promptCount || responses.Any(static r => r is null))
            {
                throw new ArgumentException($"One response per prompt is needed: {_promptCount}.", nameof(responses));
            }

            _decision = Decision.None;
            SendSecret(message);
            Host.ResumeInput();
        }
        finally
        {
            foreach (byte[]? response in responses)
            {
                CryptographicOperations.ZeroMemory(response);
            }
        }
    }

    public void SkipCredential()
    {
        if (_state != State.Authenticating || _decision == Decision.None)
        {
            throw new InvalidOperationException("No credential is being asked about.");
        }

        // The next request abandons whatever the server is still waiting for (RFC 4252 §5.1).
        _decision = Decision.None;
        _sent = Sent.Nothing;
        _credential = null;
        _candidates.Clear();
        Host.ResumeInput();
        NextAttempt();
    }

    public void ProvideGssapiToken(ReadOnlySpan<byte> outputToken, bool complete, ReadOnlySpan<byte> mic)
    {
        Expect(Decision.GssapiStep);
        if (complete ? mic.IsEmpty : outputToken.IsEmpty)
        {
            throw new ArgumentException(complete ? "An established context needs its MIC." : "A step that goes on needs a token.");
        }

        _decision = Decision.None;
        _sent = Sent.GssapiToken;
        if (!outputToken.IsEmpty)
        {
            Host.Send(new UserAuthGssapiTokenMessage(outputToken.ToArray()));
        }

        if (complete)
        {
            _sent = Sent.GssapiMic;
            Host.Send(new UserAuthGssapiMicMessage(mic.ToArray()));
        }

        Host.ResumeInput();
    }

    /// <summary>Gives up on the credential and keeps the reason for the error, should nothing else succeed.</summary>
    public void SkipCredential(string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        AddHint(reason);
        SkipCredential();
    }

    private void AddHint(string hint)
    {
        if (_hints.Count < 4 && !_hints.Contains(hint))
        {
            _hints.Add(hint);
        }
    }

    private void GssapiStep(ReadOnlyMemory<byte> token)
    {
        CountRound();
        _decision = Decision.GssapiStep;
        Host.PauseInput();
        Host.Raise(new GssapiTokenRequired((SshGssapiCredential)_credential!, Kerberos.Mechanism, token,
            GssapiMicData(Host.SessionId.Span, Client.UserName)));
    }

    private void GssapiChosen(UserAuthGssapiResponseMessage message)
    {
        if (!message.Mechanism.Span.SequenceEqual(Kerberos.Mechanism.Span))
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "The server chose a mechanism that was not offered.");
        }

        _sent = Sent.GssapiToken;
        _gssapiRounds = 0;
        GssapiStep(default);
    }

    private void GssapiToken(UserAuthGssapiTokenMessage message)
    {
        // An empty token would read as the start of a new context.
        if (message.Token.Length is 0 or > Kerberos.MaxTokenBytes || ++_gssapiRounds > Kerberos.MaxRounds)
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "The server's GSS-API tokens are empty, too long or too many.");
        }

        GssapiStep(message.Token.ToArray());
    }

    private static bool HasAlgorithm(ReadOnlySpan<byte> signatureBlob, string algorithm)
    {
        try
        {
            return new SshReader(signatureBlob, "SSH signature").ReadAscii() == algorithm;
        }
        catch (SshParseException)
        {
            return false;
        }
    }

    private void Expect(Decision decision)
    {
        if (_state != State.Authenticating || _decision != decision)
        {
            throw new InvalidOperationException("The engine is not waiting for this answer.");
        }
    }

    private void SendPassword(PasswordAuthMethod method)
    {
        try
        {
            _decision = Decision.None;
            Send(Sent.Password, method);
            Host.ResumeInput();
        }
        finally
        {
            method.Wipe();
        }
    }

    private void Send(Sent sent, AuthMethodData method)
    {
        _sent = sent;
        string name = method is PublicKeyAuthMethod ? PublicKeyAuthMethod.Plain : method.MethodName;
        if (sent != Sent.None && !_tried.Contains(name))
        {
            _tried.Add(name);
        }

        SendSecret(new UserAuthRequestMessage(Client.UserName, ConnectionService, method));
    }

    private void ReceiveFromServer(ReadOnlySpan<byte> payload)
    {
        if (_decision != Decision.None)
        {
            // Only a banner may arrive while the caller decides, and the engine normally holds even that back.
            if ((SshMessageNumber)payload[0] != SshMessageNumber.UserAuthBanner)
            {
                throw Unexpected();
            }
        }

        switch ((SshMessageNumber)payload[0])
        {
            case SshMessageNumber.ServiceAccept when _state == State.ServiceRequested:
                if (ServiceAcceptMessage.Read(payload).ServiceName != UserAuthService)
                {
                    throw Unexpected();
                }

                _state = State.Authenticating;
                Send(Sent.None, new NoneAuthMethod());
                break;
            case SshMessageNumber.UserAuthBanner:
                Banner(UserAuthBannerMessage.Read(payload));
                break;
            case SshMessageNumber.UserAuthSuccess when _state == State.Authenticating && _sent is not (Sent.Nothing or Sent.KeyQuery or Sent.Gssapi or Sent.GssapiToken):
                UserAuthSuccessMessage.Read(payload);
                _state = State.Authenticated;
                _credential = null;
                Host.CompleteAuthentication(Client.UserName, policy: null);
                break;
            case SshMessageNumber.UserAuthFailure when _state == State.Authenticating && _sent != Sent.Nothing:
                Failure(UserAuthFailureMessage.Read(payload));
                break;

            // Number 60 means what the request in progress says it means.
            case SshMessageNumber.UserAuthPkOk when _sent == Sent.KeyQuery:
                KeyAccepted(UserAuthPkOkMessage.Read(payload));
                break;
            case SshMessageNumber.UserAuthPasswdChangeReq when _sent == Sent.Password:
                PasswordChange(UserAuthPasswdChangeReqMessage.Read(payload));
                break;
            case SshMessageNumber.UserAuthInfoRequest when _sent == Sent.KeyboardInteractive:
                Prompts(UserAuthInfoRequestMessage.Read(payload));
                break;
            case SshMessageNumber.UserAuthGssapiResponse when _sent == Sent.Gssapi:
                GssapiChosen(UserAuthGssapiResponseMessage.Read(payload));
                break;
            case SshMessageNumber.UserAuthGssapiToken when _sent == Sent.GssapiToken:
                GssapiToken(UserAuthGssapiTokenMessage.Read(payload));
                break;

            // What the server says went wrong; the failure that decides follows (RFC 4462 §3.8 and §3.9).
            case SshMessageNumber.UserAuthGssapiError when _sent is Sent.GssapiToken or Sent.GssapiMic:
                UserAuthGssapiErrorMessage.Read(payload);
                CountRound();
                break;
            case SshMessageNumber.UserAuthGssapiErrorToken when _sent is Sent.GssapiToken or Sent.GssapiMic:
                UserAuthGssapiErrorTokenMessage.Read(payload);
                CountRound();
                break;
            default:
                throw Unexpected();
        }
    }

    private void Banner(UserAuthBannerMessage banner)
    {
        _bannerCharacters += banner.Message.Length;
        if (++_banners > MaxBanners || _bannerCharacters > MaxBannerCharacters)
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "The server sent too many banners.");
        }

        Host.Raise(new BannerReceived(banner.Message));
    }

    private void Failure(UserAuthFailureMessage failure)
    {
        _serverMethods = failure.MethodsThatCanContinue;
        _sent = Sent.Nothing;

        // A credential that has had its partial success is done; so is one the server no longer allows.
        if (failure.PartialSuccess || (_credential is { } credential && !_serverMethods.Contains(credential.Method, StringComparer.Ordinal)))
        {
            _candidates.Clear();
        }

        NextAttempt();
    }

    private void KeyAccepted(UserAuthPkOkMessage message)
    {
        PublicKeyAuthMethod query = _publicKey!;
        if (message.Algorithm != query.Algorithm || !message.PublicKey.Span.SequenceEqual(query.PublicKey.Span))
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "The server accepted a key that was not offered.");
        }

        _sent = Sent.Nothing;
        byte[] data = SshSignatures.PublicKeySignedData(Host.SessionId.Span, Client.UserName, ConnectionService, query);
        AskSignature(query.PublicKey, query.Algorithm, data);
    }

    private void PasswordChange(UserAuthPasswdChangeReqMessage message)
    {
        CountRound();
        _decision = Decision.NewPassword;
        Host.PauseInput();
        Host.Raise(new PasswordChangeRequired((SshPasswordCredential)_credential!, message.Prompt));
    }

    private void Prompts(UserAuthInfoRequestMessage message)
    {
        CountRound();
        _promptCount = message.Prompts.Count;
        _decision = Decision.Prompts;
        Host.PauseInput();
        Host.Raise(new KeyboardInteractivePrompted((SshKeyboardInteractiveCredential)_credential!, message.Name, message.Instruction, message.Prompts));
    }

    private void CountRound()
    {
        if (++_rounds > MaxServerRounds)
        {
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "The server asked too many questions.");
        }
    }

    private void AskSignature(ReadOnlyMemory<byte> publicKeyBlob, string algorithm, byte[] data)
    {
        _decision = Decision.Signature;
        Host.PauseInput();
        Host.Raise(new SignatureRequired(publicKeyBlob, algorithm, data, _credential));
    }

    private void NextAttempt()
    {
        var credentials = Client.Credentials;
        while (true)
        {
            if (_candidates.TryDequeue(out string? algorithm))
            {
                Attempt(_credential!, algorithm);
                return;
            }

            int next = 0;
            while (next < _used.Length && (_used[next] || !_serverMethods.Contains(credentials[next].Method, StringComparer.Ordinal)))
            {
                next++;
            }

            if (next == _used.Length)
            {
                Fail(new SshAuthenticationException(Client.UserName, _tried, _serverMethods, _hints.Count > 0 ? string.Join(' ', _hints) : null), SshDisconnectReason.NoMoreAuthMethodsAvailable, "no more authentication methods");
                return;
            }

            _used[next] = true;
            _credential = credentials[next];
            _rounds = 0;
            switch (_credential)
            {
                case SshPasswordCredential password:
                    _decision = Decision.Password;
                    Host.PauseInput();
                    Host.Raise(new PasswordRequired(password));
                    return;
                case SshKeyboardInteractiveCredential:
                    Send(Sent.KeyboardInteractive, new KeyboardInteractiveAuthMethod());
                    return;
                case SshPublicKeyCredential key:
                    OfferAlgorithms(key);
                    break;
                case SshHostBasedCredential hostBased:
                    OfferAlgorithms(hostBased.HostKey, hostBased.Algorithms);
                    break;
                case SshGssapiCredential:
                    Send(Sent.Gssapi, new GssapiWithMicAuthMethod([Kerberos.Mechanism]));
                    return;
            }
        }
    }

    // Queues the signature algorithms to offer this key with, in the order of the caller's preferences.
    private void OfferAlgorithms(SshPublicKeyCredential key, ImmutableArray<string> only = default)
    {
        IReadOnlyList<string> advertised = Host.ServerSignatureAlgorithms;
        ImmutableArray<string> wanted = only.IsDefaultOrEmpty ? [.. _signatureAlgorithms] : only;

        // OpenSSH 7.4's sshd lists ssh-rsa but no rsa-sha2 name, and accepts rsa-sha2 signatures (observed). Such a list, with
        // no RSA signature we want on it, settles nothing: each is tried, as without one.
        bool settled = advertised.Count > 0 && (!advertised.Contains("ssh-rsa", StringComparer.Ordinal)
            || wanted.Any(a => SshSignatures.BaseAlgorithm(a) is var n && SshSignatures.Fits(key.PublicKey, n) && advertised.Contains(n, StringComparer.Ordinal)));
        // For the error, should the login fail: a DSA key is not offered at all until ssh-dss is named.
        if (key.PublicKey.Type == SshKeyType.Dsa && only.IsDefault && !_signatureAlgorithms.Contains("ssh-dss", StringComparer.Ordinal))
        {
            AddHint($"A DSA key was not offered: ssh-dss is off because it is weak. To allow it, set {SshAlgorithms.AddInstruction(Options.Algorithms, SshRole.Client, ["ssh-dss"])} "
                + "in SshClientSettings, write \"PubkeyAcceptedAlgorithms +ssh-dss\" in ssh_config, or give onessh -o PubkeyAcceptedAlgorithms=+ssh-dss.");
        }

        foreach (string algorithm in wanted)
        {
            string name = SshSignatures.BaseAlgorithm(algorithm);
            if (SshSignatures.IsCertificateAlgorithm(algorithm) != (key.Certificate is not null) || !SshSignatures.Fits(key.PublicKey, name))
            {
                continue;
            }

            if (key.PublicKey.Type == SshKeyType.Rsa && only.IsDefault)
            {
                HintAtSha1(key, advertised);
            }

            // RFC 8332 §3.3: server-sig-algs settles which RSA signature to use; one request is enough then.
            if (key.PublicKey.Type == SshKeyType.Rsa && settled)
            {
                if (!advertised.Contains(name, StringComparer.Ordinal))
                {
                    continue;
                }

                _candidates.Enqueue(algorithm);
                return;
            }

            // Without it each is tried in turn, which is how old devices that only know ssh-rsa are reached when it is enabled.
            _candidates.Enqueue(algorithm);
        }
    }

    // For the error, should the login fail: a server that knows ssh-rsa (SHA-1) only refuses the key however right it is.
    private void HintAtSha1(SshPublicKeyCredential key, IReadOnlyList<string> advertised)
    {
        string sha1 = key.Certificate is null ? "ssh-rsa" : "ssh-rsa-cert-v01@openssh.com";
        bool silent = advertised.Count == 0;
        if (_signatureAlgorithms.Contains(sha1, StringComparer.Ordinal)
            || (!silent && (!advertised.Contains("ssh-rsa", StringComparer.Ordinal)
                || advertised.Any(static name => name.StartsWith("rsa-sha2-", StringComparison.Ordinal)))))
        {
            return;
        }

        string server = silent
            ? "The server did not say which RSA signatures it takes. If it is an old one that knows only SHA-1 (ssh-rsa)"
            : "The server takes RSA signatures with SHA-1 (ssh-rsa) only";
        AddHint($"{server}: that is off because it is weak. To allow it, set {SshAlgorithms.AddInstruction(Options.Algorithms, SshRole.Client, [sha1])} "
            + $"in SshClientSettings, write \"PubkeyAcceptedAlgorithms +{sha1}\" in ssh_config, or give onessh -o PubkeyAcceptedAlgorithms=+{sha1}.");
    }

    private void Attempt(SshCredential credential, string algorithm)
    {
        _publicKey = null;
        _hostBased = null;
        if (credential is SshPublicKeyCredential key)
        {
            ReadOnlyMemory<byte> blob = key.Certificate is { } certificate ? certificate.Blob : key.PublicKey.Blob;
            // A null literal here would convert to an empty memory, not to no value.
            ReadOnlyMemory<byte>? hostKey = Host.ServerSupportsHostBoundAuthentication ? Host.ServerHostKey : default(ReadOnlyMemory<byte>?);
            _publicKey = new PublicKeyAuthMethod(algorithm, blob, Signature: null, hostKey);
            Send(Sent.KeyQuery, _publicKey);
            return;
        }

        var hostBased = (SshHostBasedCredential)credential;
        SshPublicKeyCredential host = hostBased.HostKey;
        ReadOnlyMemory<byte> hostBlob = host.Certificate is { } hostCertificate ? hostCertificate.Blob : host.PublicKey.Blob;
        _hostBased = new HostBasedAuthMethod(algorithm, hostBlob, hostBased.ClientHostName, hostBased.ClientUserName, default);
        byte[] data = SshSignatures.HostBasedSignedData(Host.SessionId.Span, Client.UserName, ConnectionService, algorithm, hostBlob.Span,
            hostBased.ClientHostName, hostBased.ClientUserName);
        AskSignature(hostBlob, algorithm, data);
    }
}
