using RecursiveAI.OneSsh.Algorithms;
using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Gssapi;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Protocol.Authentication;

// The server's side. Every refusal is the same message, whatever its cause, so that the replies do not tell whether a user exists.
internal sealed partial class AuthenticationLayer
{
    // Bounds what failures alone do not count: key queries, password changes, prompt rounds and abandoned attempts.
    private const int MinimumRequestLimit = 64;

    private IReadOnlyList<string> _allowed = [];
    private readonly List<string> _methodsSeen = [];
    private SshAuthenticationAttempt? _attempt;

    // The arrays behind the pending attempt's secrets.
    private readonly List<byte[]> _secrets = [];
    private PublicKeyAuthMethod? _keyQuery;
    private string? _userName;
    private string? _serviceName;
    private int _requests;
    private int _failures;
    private int _expectedResponses = -1;
    private bool _partial;
    private bool _noneSeen;

    // The gssapi-with-mic exchange in progress (RFC 4462 §3), and whether one just ended badly, so that what the client had
    // already sent for it is let pass.
    private GssapiExchange? _gssapi;
    private bool _gssapiEnded;

    // The first refusal of "none" is how a client learns the methods, not a failed attempt.
    private bool _countNextRefusal = true;

    private int RequestLimit => (int)Math.Max(MinimumRequestLimit, Math.Min(int.MaxValue, 8L * Host.Limits.MaxAuthenticationAttempts));

    public void Accept(SshSessionPolicy policy, bool allowAbsentUser = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        SshAuthenticationAttempt attempt = Pending();
        RejectQuery(attempt);
        if (!allowAbsentUser && RefuseAbsentUser(attempt))
        {
            return;
        }

        WipePendingAttempt();
        Host.Send(new UserAuthSuccessMessage());
        _state = State.Authenticated;
        Host.CompleteAuthentication(attempt.UserName, policy);
        Host.ResumeInput();
    }

    public void AcceptPublicKey()
    {
        if (Pending() is not SshPublicKeyAttempt { IsSignatureVerified: false } || _keyQuery is not { } query)
        {
            throw new InvalidOperationException("The pending attempt is not a public key query.");
        }

        WipePendingAttempt();
        Host.Send(new UserAuthPkOkMessage(query.Algorithm, query.PublicKey));
        Host.ResumeInput();
    }

    public void AcceptPartial(IReadOnlyList<string> remainingMethods)
    {
        ArgumentNullException.ThrowIfNull(remainingMethods);
        SshAuthenticationAttempt attempt = Pending();
        RejectQuery(attempt);
        if (remainingMethods.Count == 0 || remainingMethods.Any(static m => m == "none"))
        {
            throw new ArgumentException("Partial success needs at least one method that can continue, and never none.", nameof(remainingMethods));
        }

        if (RefuseAbsentUser(attempt))
        {
            return;
        }

        string[] remaining = [.. remainingMethods];
        using (var writer = new SshWriter())
        {
            new UserAuthFailureMessage(remaining, PartialSuccess: true).Write(writer);
            WipePendingAttempt();
            _allowed = remaining;
            _partial = true;
            Host.SendPayload(writer.Written);
        }

        Host.ResumeInput();
    }

    public void Reject()
    {
        Pending();
        WipePendingAttempt();
        Refuse();
        Host.ResumeInput();
    }

    public void SendPrompts(string name, string instruction, IReadOnlyList<SshPrompt> prompts)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(instruction);
        ArgumentNullException.ThrowIfNull(prompts);
        if (Pending() is not SshKeyboardInteractiveAttempt)
        {
            throw new InvalidOperationException("The pending attempt is not keyboard-interactive.");
        }

        // RFC 4256 §3.2: prompts must not be empty.
        if (prompts.Count > MaxPrompts || prompts.Any(static p => string.IsNullOrEmpty(p?.Prompt)))
        {
            throw new ArgumentException($"At most {MaxPrompts} prompts, none of them empty.", nameof(prompts));
        }

        WipePendingAttempt();
        _expectedResponses = prompts.Count;
        Host.Send(new UserAuthInfoRequestMessage(name, instruction, string.Empty, prompts));
        Host.ResumeInput();
    }

    public void RequirePasswordChange(string prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        if (Pending() is not SshPasswordAttempt)
        {
            throw new InvalidOperationException("The pending attempt is not a password.");
        }

        WipePendingAttempt();
        Host.Send(new UserAuthPasswdChangeReqMessage(prompt));
        Host.ResumeInput();
    }

    public void AcceptGssapiToken(ReadOnlySpan<byte> outputToken, bool complete)
    {
        GssapiExchange exchange = PendingGssapi(GssapiAwaits.TokenAnswer);
        if (!complete && outputToken.IsEmpty)
        {
            FailGssapi("the context did not go on");
            return;
        }

        exchange.Awaits = GssapiAwaits.Peer;
        exchange.Complete = complete;
        if (!outputToken.IsEmpty)
        {
            Host.Send(new UserAuthGssapiTokenMessage(outputToken.ToArray()));
        }

        Host.ResumeInput();
    }

    /// <summary>The MIC held: the principal goes to the application like any other attempt.</summary>
    public void CompleteGssapi(string principalName)
    {
        ArgumentException.ThrowIfNullOrEmpty(principalName);
        GssapiExchange exchange = PendingGssapi(GssapiAwaits.MicAnswer);
        _gssapi = null;
        Ask(new SshGssapiAttempt(exchange.UserName, Host.SessionId, principalName));
    }

    public void FailGssapi(string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        if (_state != State.Authenticating || _gssapi is not { Awaits: not GssapiAwaits.Peer } exchange)
        {
            throw new InvalidOperationException("No GSS-API answer is pending.");
        }

        EndGssapi();
        RefuseByEngine(exchange.UserName, "gssapi-with-mic", reason);
        Host.ResumeInput();
    }

    private GssapiExchange PendingGssapi(GssapiAwaits awaits) =>
        _state == State.Authenticating && _gssapi is { } exchange && exchange.Awaits == awaits
            ? exchange
            : throw new InvalidOperationException("No GSS-API answer of this kind is pending.");

    private void EndGssapi()
    {
        _gssapi = null;
        _gssapiEnded = true;
    }

    // False when the message is not part of an exchange, which the caller judges.
    private bool ReceiveGssapi(SshMessageNumber number, ReadOnlySpan<byte> payload)
    {
        if (number is not (SshMessageNumber.UserAuthGssapiToken or SshMessageNumber.UserAuthGssapiExchangeComplete
            or SshMessageNumber.UserAuthGssapiErrorToken or SshMessageNumber.UserAuthGssapiMic))
        {
            return false;
        }

        if (_gssapi is not { } exchange)
        {
            if (_gssapiEnded)
            {
                CountRequest();
            }

            return _gssapiEnded;
        }

        // The engine holds input back while an answer is pending.
        if (exchange.Awaits != GssapiAwaits.Peer)
        {
            throw Unexpected();
        }

        switch (number)
        {
            case SshMessageNumber.UserAuthGssapiToken:
                UserAuthGssapiTokenMessage token = UserAuthGssapiTokenMessage.Read(payload);
                if (exchange.Complete || token.Token.Length is 0 or > Kerberos.MaxTokenBytes || ++exchange.Rounds > Kerberos.MaxRounds)
                {
                    Abandon("the tokens are empty, too long, too many or follow an established context");
                }
                else
                {
                    exchange.Awaits = GssapiAwaits.TokenAnswer;
                    Host.PauseInput();
                    Host.Raise(new GssapiTokenReceived(exchange.UserName, token.Token.ToArray(), exchange.Rounds == 1));
                }

                break;
            case SshMessageNumber.UserAuthGssapiMic:
                UserAuthGssapiMicMessage mic = UserAuthGssapiMicMessage.Read(payload);
                if (!exchange.Complete)
                {
                    Abandon("a MIC arrived before the context was established");
                }
                else
                {
                    exchange.Awaits = GssapiAwaits.MicAnswer;
                    Host.PauseInput();
                    Host.Raise(new GssapiMicReceived(mic.Mic.ToArray(), GssapiMicData(Host.SessionId.Span, exchange.UserName)));
                }

                break;
            case SshMessageNumber.UserAuthGssapiExchangeComplete:
                // Only for contexts that cannot protect a message, which are not taken (RFC 4462 §3.6).
                UserAuthGssapiExchangeCompleteMessage.Read(payload);
                Abandon("the client sent no MIC");
                break;
            default:
                // RFC 4462 §3.9: the client gives up, and must not be answered.
                UserAuthGssapiErrorTokenMessage.Read(payload);
                EndGssapi();
                break;
        }

        return true;

        void Abandon(string reason)
        {
            string userName = _gssapi!.UserName;
            EndGssapi();
            RefuseByEngine(userName, "gssapi-with-mic", reason);
        }
    }

    private void Gssapi(UserAuthRequestMessage request, GssapiWithMicAuthMethod method)
    {
        if (!method.Mechanisms.Any(static m => m.Span.SequenceEqual(Kerberos.Mechanism.Span)))
        {
            RefuseByEngine(request.UserName, method.MethodName, "no mechanism offered is supported");
            return;
        }

        _gssapi = new GssapiExchange(request.UserName);
        Host.Send(new UserAuthGssapiResponseMessage(Kerberos.Mechanism));
    }

    // A security key signature without its user present counts only where the acceptance says so.
    private bool RefuseAbsentUser(SshAuthenticationAttempt attempt)
    {
        if (attempt is not SshPublicKeyAttempt { SecurityKeyFlags: { } flags } offered || (flags & SshSignatures.UserPresent) != 0)
        {
            return false;
        }

        WipePendingAttempt();
        RefuseByEngine(offered.UserName, "publickey", "the security key's user was not present", offered.PublicKey);
        Host.ResumeInput();
        return true;
    }

    // For the log of whoever runs the server, when the client is an old one: the client itself is told nothing.
    private string NotAccepted(string algorithm) =>
        SshAlgorithms.IsLegacy(algorithm) && SshAlgorithms.IsAvailable(algorithm) && !_signatureAlgorithms.Contains(algorithm, StringComparer.Ordinal)
            ? $"the signature algorithm {algorithm} is weak and off by default; to accept it, set "
                + $"{SshAlgorithms.AddInstruction(Options.Algorithms, SshRole.Server, [algorithm])} in SshServerSettings"
            : "the key or its algorithm is not accepted";

    // A refusal the application never heard of, reported so that it can be logged.
    private void RefuseByEngine(string userName, string method, string reason, SshPublicKey? key = null)
    {
        Host.Raise(new AuthenticationAttemptRefused(userName, method, reason, key?.Fingerprint));
        Refuse();
    }

    private static void RejectQuery(SshAuthenticationAttempt attempt)
    {
        if (attempt is SshPublicKeyAttempt { IsSignatureVerified: false })
        {
            throw new InvalidOperationException("A public key query never authenticates: answer with AcceptPublicKey or RejectAuthentication.");
        }
    }

    private SshAuthenticationAttempt Pending() =>
        _state == State.Authenticating && _attempt is { } attempt ? attempt : throw new InvalidOperationException("No authentication attempt is pending.");

    private void WipePendingAttempt()
    {
        foreach (byte[] secret in _secrets)
        {
            CryptographicOperations.ZeroMemory(secret);
        }

        _secrets.Clear();
        _attempt = null;
        _keyQuery = null;
    }

    private void ReceiveFromClient(ReadOnlySpan<byte> payload)
    {
        // The engine holds input back while a decision is pending.
        if (_attempt is not null)
        {
            throw Unexpected();
        }

        var number = (SshMessageNumber)payload[0];
        if (_state == State.Authenticating && ReceiveGssapi(number, payload))
        {
            return;
        }

        if (_state == State.ServiceRequested)
        {
            if (number != SshMessageNumber.ServiceRequest)
            {
                throw Unexpected();
            }

            AcceptService(ServiceRequestMessage.Read(payload));
            return;
        }

        switch (number)
        {
            case SshMessageNumber.UserAuthRequest:
                Request(UserAuthRequestMessage.Read(payload));
                break;
            case SshMessageNumber.UserAuthInfoResponse when _expectedResponses >= 0:
                Responses(UserAuthInfoResponseMessage.Read(payload));
                break;
            default:
                throw Unexpected();
        }
    }

    private void AcceptService(ServiceRequestMessage request)
    {
        if (request.ServiceName != UserAuthService)
        {
            Fail(new SshProtocolException(SshDisconnectReason.ServiceNotAvailable, "The client asked for a service that is not available."), SshDisconnectReason.ServiceNotAvailable, "service not available");
            return;
        }

        _state = State.Authenticating;
        Host.Send(new ServiceAcceptMessage(UserAuthService));
        if (((SshServerEngineOptions)Options).Banner is { Length: > 0 } banner)
        {
            Host.Send(new UserAuthBannerMessage(banner));
        }
    }

    private void Request(UserAuthRequestMessage request)
    {
        // RFC 4252 §5.1: a new request abandons the one in progress without a failure message.
        _expectedResponses = -1;
        _gssapi = null;
        _gssapiEnded = false;
        if (!CountRequest() || !CheckNames(request))
        {
            (request.Method as PasswordAuthMethod)?.Wipe();
            return;
        }

        string method = request.Method is PublicKeyAuthMethod ? PublicKeyAuthMethod.Plain : request.Method.MethodName;
        if (_methodsSeen.Count < 16 && method != "none" && !_methodsSeen.Contains(method))
        {
            _methodsSeen.Add(method);
        }

        _countNextRefusal = true;
        ReadOnlyMemory<byte> sessionId = Host.SessionId;
        if (request.Method is NoneAuthMethod)
        {
            bool first = !_noneSeen;
            _noneSeen = true;
            if (_partial)
            {
                Refuse();
            }
            else
            {
                _countNextRefusal = !first;
                Ask(new SshNoneAttempt(request.UserName, sessionId));
            }

            return;
        }

        if (!_allowed.Contains(method, StringComparer.Ordinal))
        {
            (request.Method as PasswordAuthMethod)?.Wipe();
            RefuseByEngine(request.UserName, method, "the method is not allowed");
            return;
        }

        switch (request.Method)
        {
            case PasswordAuthMethod password:
                if (password.Password.Length > MaxPasswordBytes || password.NewPassword?.Length > MaxPasswordBytes)
                {
                    password.Wipe();
                    RefuseByEngine(request.UserName, method, "the password is too long");
                }
                else
                {
                    ReadOnlyMemory<byte>? replacement = password.NewPassword is { } value ? value : default(ReadOnlyMemory<byte>?);
                    _secrets.Add(password.Password);
                    if (password.NewPassword is { } secret)
                    {
                        _secrets.Add(secret);
                    }

                    Ask(new SshPasswordAttempt(request.UserName, sessionId, password.Password, replacement));
                }

                break;
            case PublicKeyAuthMethod publicKey:
                PublicKey(request, publicKey);
                break;
            case KeyboardInteractiveAuthMethod:
                Ask(new SshKeyboardInteractiveAttempt(request.UserName, sessionId, responses: null));
                break;
            case HostBasedAuthMethod hostBased:
                HostBased(request, hostBased);
                break;
            case GssapiWithMicAuthMethod gssapi:
                Gssapi(request, gssapi);
                break;
            default:
                RefuseByEngine(request.UserName, method, "the method is not supported");
                break;
        }
    }

    private void Responses(UserAuthInfoResponseMessage message)
    {
        int expected = _expectedResponses;
        _expectedResponses = -1;
        if (!CountRequest())
        {
            message.Wipe();
            return;
        }

        _countNextRefusal = true;

        // RFC 4256 §3.4: a wrong number of responses is a failure.
        if (message.Responses.Count != expected || message.Responses.Any(static r => r.Length > MaxPasswordBytes))
        {
            message.Wipe();
            RefuseByEngine(_userName!, "keyboard-interactive", "the responses do not fit the prompts");
            return;
        }

        ReadOnlyMemory<byte>[] responses = [.. message.Responses.Select(static r => (ReadOnlyMemory<byte>)r)];
        _secrets.AddRange(message.Responses);
        Ask(new SshKeyboardInteractiveAttempt(_userName!, Host.SessionId, responses));
    }

    private bool CountRequest()
    {
        if (++_requests <= RequestLimit)
        {
            return true;
        }

        TooMany("too many authentication requests");
        return false;
    }

    private bool CheckNames(UserAuthRequestMessage request)
    {
        if (_userName is null)
        {
            if (System.Text.Encoding.UTF8.GetByteCount(request.UserName) > MaxUserNameBytes)
            {
                Fail(new SshProtocolException(SshDisconnectReason.IllegalUserName, "The user name is too long."), SshDisconnectReason.IllegalUserName, "user name too long");
                return false;
            }

            _userName = request.UserName;
            _serviceName = request.ServiceName;
        }
        else if (_userName != request.UserName || _serviceName != request.ServiceName)
        {
            // RFC 4252 §5 allows disconnecting instead of flushing what earlier requests established.
            Fail(new SshProtocolException(SshDisconnectReason.ProtocolError, "The user or service name changed during authentication."), SshDisconnectReason.ProtocolError, "user or service changed");
            return false;
        }

        if (request.ServiceName != ConnectionService)
        {
            Fail(new SshProtocolException(SshDisconnectReason.ServiceNotAvailable, "The client asked for a service that is not available."), SshDisconnectReason.ServiceNotAvailable, "service not available");
            return false;
        }

        return true;
    }

    private void PublicKey(UserAuthRequestMessage request, PublicKeyAuthMethod method)
    {
        // The host-bound method must name the host key of this connection.
        if (method.ServerHostKey is { } bound && !bound.Span.SequenceEqual(Host.ServerHostKey.Span))
        {
            RefuseByEngine(request.UserName, "publickey", "the request names another host key");
            return;
        }

        if (!TryReadKey(method.Algorithm, method.PublicKey.Span, out SshPublicKey? key, out SshCertificate? certificate))
        {
            RefuseByEngine(request.UserName, "publickey", NotAccepted(method.Algorithm));
            return;
        }

        byte? securityKeyFlags = null;
        if (method.Signature is { } signature)
        {
            byte[] data = SshSignatures.PublicKeySignedData(Host.SessionId.Span, request.UserName, request.ServiceName, method);
            if (!SshSignatures.Verify(key, SshSignatures.BaseAlgorithm(method.Algorithm), data, signature.Span, out securityKeyFlags))
            {
                RefuseByEngine(request.UserName, "publickey", "the signature does not verify", key);
                return;
            }
        }
        else
        {
            _keyQuery = method;
        }

        Ask(new SshPublicKeyAttempt(request.UserName, Host.SessionId, key, certificate, method.Algorithm, method.Signature is not null)
        {
            SecurityKeyFlags = securityKeyFlags,
        });
    }

    private void HostBased(UserAuthRequestMessage request, HostBasedAuthMethod method)
    {
        if (!TryReadKey(method.Algorithm, method.HostKey.Span, out SshPublicKey? key, out SshCertificate? certificate))
        {
            RefuseByEngine(request.UserName, "hostbased", "the key or its algorithm is not accepted");
            return;
        }

        byte[] data = SshSignatures.HostBasedSignedData(Host.SessionId.Span, request.UserName, request.ServiceName, method.Algorithm,
            method.HostKey.Span, method.ClientHostName, method.ClientUserName);
        if (!SshSignatures.Verify(key, SshSignatures.BaseAlgorithm(method.Algorithm), data, method.Signature.Span))
        {
            RefuseByEngine(request.UserName, "hostbased", "the signature does not verify", key);
            return;
        }

        Ask(new SshHostBasedAttempt(request.UserName, Host.SessionId, key, certificate, method.ClientHostName, method.ClientUserName));
    }

    // Parses a key or certificate blob that must match an algorithm this server accepts. Authority, validity and principals of a
    // certificate are the authenticator's to check.
    private bool TryReadKey(string algorithm, ReadOnlySpan<byte> blob, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out SshPublicKey? key, out SshCertificate? certificate)
    {
        key = null;
        certificate = null;
        if (!_signatureAlgorithms.Contains(algorithm, StringComparer.Ordinal))
        {
            return false;
        }

        try
        {
            if (SshSignatures.IsCertificateAlgorithm(algorithm))
            {
                if (!SshCertificate.TryParse(blob, out certificate) || certificate is null
                    || !_authorityAlgorithms.Contains(new SshReader(certificate.Signature.Span, "SSH signature").ReadAscii(), StringComparer.Ordinal))
                {
                    return false;
                }

                key = certificate.PublicKey;
                if (certificate.TypeName != SshSignatures.CertificateAlgorithm(key.TypeName))
                {
                    return false;
                }
            }
            else if (!SshPublicKey.TryParse(blob, out key) || key is null)
            {
                return false;
            }

            return SshSignatures.Fits(key, SshSignatures.BaseAlgorithm(algorithm));
        }
        catch (Exception e) when (e is FormatException or ArgumentException or CryptographicException or NotSupportedException or OverflowException)
        {
            return false;
        }
    }

    private void Ask(SshAuthenticationAttempt attempt)
    {
        _attempt = attempt;
        Host.PauseInput();
        Host.Raise(new AuthenticationRequested(attempt));
    }

    private void Refuse()
    {
        if (_countNextRefusal && ++_failures >= Host.Limits.MaxAuthenticationAttempts)
        {
            TooMany("too many authentication failures");
            return;
        }

        _countNextRefusal = true;
        Host.Send(new UserAuthFailureMessage(_allowed, PartialSuccess: false));
    }

    private void TooMany(string description) =>
        Fail(new SshAuthenticationException(_userName ?? string.Empty, _methodsSeen, _allowed), SshDisconnectReason.NoMoreAuthMethodsAvailable, description);

    private enum GssapiAwaits
    {
        Peer,
        TokenAnswer,
        MicAnswer,
    }

    private sealed class GssapiExchange(string userName)
    {
        public string UserName { get; } = userName;

        public GssapiAwaits Awaits { get; set; }

        public int Rounds { get; set; }

        public bool Complete { get; set; }
    }
}
