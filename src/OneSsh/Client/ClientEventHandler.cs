using System.Linq;
using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client.Forwarding;
using RecursiveAI.OneSsh.Gssapi;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>Answers a client engine's questions from the connection's settings and routes channel events to sessions.</summary>
internal sealed class ClientEventHandler(SshClientSettings settings) : ISshEventHandler
{
    private readonly TaskCompletionSource _authenticated = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task Authenticated => _authenticated.Task;

    /// <summary>The address the transport reached, when it says.</summary>
    public System.Net.IPEndPoint? Peer { get; init; }

    /// <summary>The global requests sent and the remote forwards asked for.</summary>
    public RemoteForwards Forwards { get; } = new();

    /// <summary>The agent that sessions of this connection asked to have forwarded.</summary>
    public AgentForwarding Agent { get; } = new(settings);

    public X11Forwarding X11 { get; } = new(settings);

    /// <summary>The host key update the server's announcement started; completed when there is none.</summary>
    public Task HostKeyUpdate { get; private set; } = Task.CompletedTask;

    private SshHostKeyContext? _hostKey;
    private SshHostKeyContext? _presented;
    private string _peerIdentification = "";
    private volatile SshTransportInfo? _transport;

    /// <summary>The latest key exchange; set before authentication starts.</summary>
    public SshTransportInfo? Transport => _transport;
    private bool _hostKeysAnnounced;
    private Kerberos.Initiator? _kerberos;

    // Fetching a service ticket talks to the KDC.
    private static readonly TimeSpan KerberosStepTimeout = TimeSpan.FromSeconds(30);

    public async ValueTask HandleAsync(SshEvent sshEvent, SshDriver driver, CancellationToken cancellationToken)
    {
        // Events queued before the connection ended ask nothing any more: do not bother the caller's callbacks.
        if (driver.IsClosed && sshEvent is not (ChannelRequestReceived or ChannelReplyReceived or Protocol.Authenticated))
        {
            return;
        }

        switch (sshEvent)
        {
            case PeerIdentified peer:
                _peerIdentification = peer.Identification;
                break;
            case KeyExchangeCompleted exchange when _presented is { } presented:
                _transport = new SshTransportInfo(exchange.Algorithms, _peerIdentification, presented.HostKey, presented.Certificate);
                break;
            case BannerReceived banner:
                settings.OnBanner?.Invoke(banner.Message);
                break;
            case HostKeyVerificationRequired question:
                await VerifyHostKeyAsync(question, driver, cancellationToken).ConfigureAwait(false);
                break;
            case SignatureRequired question:
                await SignAsync(question, driver, cancellationToken).ConfigureAwait(false);
                break;
            case PasswordRequired question:
                await PasswordAsync(question.Credential, driver, cancellationToken).ConfigureAwait(false);
                break;
            case PasswordChangeRequired question:
                await ChangePasswordAsync(question, driver, cancellationToken).ConfigureAwait(false);
                break;
            case KeyboardInteractivePrompted question:
                await RespondAsync(question, driver, cancellationToken).ConfigureAwait(false);
                break;
            case GssapiTokenRequired question:
                await GssapiAsync(question, driver, cancellationToken).ConfigureAwait(false);
                break;
            case Protocol.Authenticated:
                _kerberos?.Dispose();
                _kerberos = null;
                _authenticated.TrySetResult();
                break;
            case ChannelOpenRequested { Data: AuthAgentOpenData } open when Agent.TryAccept(open.Channel, driver, cancellationToken):
                break;
            case ChannelOpenRequested { Data: X11OpenData } open when X11.TryAccept(open.Channel, driver, cancellationToken):
                break;
            case ChannelOpenRequested open when Forwards.Match(open.Data) is { } forward && forward.TryAccept(open.Channel):
                break;
            case ChannelOpenRequested open:
                // Nothing we asked for, or more than the forward takes.
                driver.Answer(engine => engine.RejectChannel(open.Channel, SshChannelOpenFailureReason.AdministrativelyProhibited));
                break;
            case ChannelRequestReceived request:
                bool handled = driver.FindChannel(request.Channel)?.Owner is ClientSession session && session.OnRequest(request.Request);
                if (request.WantReply)
                {
                    driver.Answer(engine => engine.ReplyToChannelRequest(request.Channel, handled));
                }

                break;
            case ChannelReplyReceived reply:
                (driver.FindChannel(reply.Channel)?.Owner as ClientSession)?.OnReply(reply.Success);
                break;
            case GlobalReplyReceived reply:
                Forwards.OnReply(reply.Success, reply.ResponseData);
                break;
            case GlobalRequestReceived { Request: HostKeysRequest announced } request:
                if (request.WantReply)
                {
                    driver.Answer(engine => engine.ReplyToGlobalRequest(false));
                }

                // Once. It waits for a reply that only this event loop delivers, so it runs beside it.
                if (!_hostKeysAnnounced && _hostKey is { } hostKey)
                {
                    _hostKeysAnnounced = true;
                    HostKeyUpdate = Task.Run(
                        () => HostKeyUpdater.RunAsync(driver, Forwards, settings, hostKey, announced.HostKeys, cancellationToken),
                        CancellationToken.None);

                    // A failure to record a key is not a failure of the connection.
                    _ = HostKeyUpdate.ContinueWith(
                        static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
                }

                break;
            case GlobalRequestReceived { WantReply: true }:
                // Nothing else is served. Unanswered ones would hold back every later reply.
                driver.Answer(engine => engine.ReplyToGlobalRequest(false));
                break;
        }
    }

    private async ValueTask VerifyHostKeyAsync(HostKeyVerificationRequired question, SshDriver driver, CancellationToken cancellationToken)
    {
        var context = new SshHostKeyContext(settings.Host, settings.Port, question.HostKey, question.Certificate)
        {
            CertificateAuthorityAlgorithms = settings.Algorithms.CertificateAuthority,
            Time = settings.TimeProvider.GetUtcNow(),
            Peer = Peer,
        };
        _hostKey ??= context;
        _presented = context;

        // Judged before the verifier, so that a key too small to use is never recorded.
        SshHostKeyException? refusal = question.HostKey.Type == SshKeyType.Rsa && question.HostKey.KeySizeBits < settings.MinimumRsaKeyBits
            ? new SshHostKeyTooSmallException(settings.Host, settings.Port, question.HostKey, settings.MinimumRsaKeyBits)
            : (await settings.HostKeyVerifier.VerifyAsync(context, cancellationToken).ConfigureAwait(false)).ToException(context);
        driver.Answer(engine =>
        {
            if (refusal is null)
            {
                engine.AcceptHostKey();
            }
            else
            {
                engine.RejectHostKey(refusal);
            }
        });
    }

    private static async ValueTask SignAsync(SignatureRequired question, SshDriver driver, CancellationToken cancellationToken)
    {
        SshPublicKeyCredential? credential = question.Credential switch
        {
            SshPublicKeyCredential key => key,
            SshHostBasedCredential hostBased => hostBased.HostKey,
            _ => null,
        };

        byte[]? signature = null;
        if (credential is not null)
        {
            try
            {
                // A login with an agent key says which server it is for. ssh does the same, so ssh-add -h holds.
                ISigningKey signer = credential.SigningKey;
                if (question.Credential is SshPublicKeyCredential && signer is AgentSigningKey held && !OperatingSystem.IsBrowser())
                {
                    lock (driver.Gate)
                    {
                        signer = held.Bound(AgentBinding.Message(driver.Engine, forwarding: false));
                    }
                }

                signature = await SshSignatures.SignAsync(signer, question.Algorithm, question.Data.ToArray(), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                // A key that cannot sign (an unplugged token, a refusing agent) gives way to the next credential.
            }
        }

        driver.Answer(engine =>
        {
            if (signature is null)
            {
                engine.FailSignature();
            }
            else
            {
                engine.ProvideSignature(signature);
            }
        });
    }

    private async ValueTask GssapiAsync(GssapiTokenRequired question, SshDriver driver, CancellationToken cancellationToken)
    {
        const string Skipped = "Kerberos was not used: ";
        ReadOnlyMemory<byte> input = question.InputToken;
        if (input.IsEmpty)
        {
            _kerberos?.Dispose();
            _kerberos = null;
        }

        // The service is named after what the caller or the configuration called the server. An address would be turned into
        // a name by a reverse lookup, which anyone on the way can answer (RFC 4462 §7.1).
        string? target = question.Credential.TargetName;
        if (target is null)
        {
            string host = settings.Host;
            if (IPAddress.TryParse(host, out _) || host.AsSpan().IndexOfAny("/@\\ ") >= 0 || host.Any(char.IsControl))
            {
                driver.Answer(engine => engine.SkipCredential(Skipped + "connect by host name, or name the service in SshGssapiCredential.TargetName."));
                return;
            }

            target = "host/" + host;
        }

        Kerberos.Initiator? context = _kerberos;
        _kerberos = null;
        bool delegation = question.Credential.DelegateCredentials;
        Task<(Kerberos.Initiator Context, byte[]? Token, byte[]? Mic, bool Complete, string? Problem)> step = Task.Run(
            () =>
            {
                context ??= new Kerberos.Initiator(target, delegation);
                try
                {
                    byte[]? token = context.Initiate(input.Span, out bool complete, out string? problem);
                    byte[]? mic = token is not null && complete ? context.Sign(question.AuthenticationData.Span) : null;
                    return (context, token, mic, complete, problem);
                }
                catch
                {
                    context.Dispose();
                    throw;
                }
            },
            CancellationToken.None);
        try
        {
            var (used, token, mic, complete, problem) = await step.WaitAsync(KerberosStepTimeout, settings.TimeProvider, cancellationToken)
                .ConfigureAwait(false);
            if (token is null || complete)
            {
                used.Dispose();
            }
            else
            {
                _kerberos = used;
            }

            driver.Answer(engine =>
            {
                if (token is null)
                {
                    engine.SkipCredential($"{Skipped}{problem}.");
                }
                else
                {
                    engine.ProvideGssapiToken(token, complete, mic);
                }
            });
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // A step nobody waits for any more still releases its context.
            _ = step.ContinueWith(
                static t =>
                {
                    if (t.IsCompletedSuccessfully)
                    {
                        t.Result.Context.Dispose();
                    }
                    else
                    {
                        _ = t.Exception;
                    }
                },
                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            string reason = ex is TimeoutException ? "the KDC did not answer in time." : ex.Message;
            driver.Answer(engine => engine.SkipCredential(Skipped + reason));
        }
    }

    private static async ValueTask PasswordAsync(SshPasswordCredential credential, SshDriver driver, CancellationToken cancellationToken)
    {
        byte[] password;
        try
        {
            password = await credential.Provide(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Nobody answered: the next credential is tried.
            driver.Answer(engine => engine.SkipCredential());
            return;
        }

        try
        {
            driver.Answer(engine => engine.ProvidePassword(password));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }

    private static async ValueTask ChangePasswordAsync(PasswordChangeRequired question, SshDriver driver, CancellationToken cancellationToken)
    {
        (byte[] Old, byte[] New)? change = question.Credential.ChangePassword is { } ask
            ? await ask(question.Prompt, cancellationToken).ConfigureAwait(false)
            : null;
        try
        {
            driver.Answer(engine =>
            {
                if (change is { } passwords)
                {
                    engine.ProvideNewPassword(passwords.Old, passwords.New);
                }
                else
                {
                    engine.SkipCredential();
                }
            });
        }
        finally
        {
            if (change is { } passwords)
            {
                CryptographicOperations.ZeroMemory(passwords.Old);
                CryptographicOperations.ZeroMemory(passwords.New);
            }
        }
    }

    private static async ValueTask RespondAsync(KeyboardInteractivePrompted question, SshDriver driver, CancellationToken cancellationToken)
    {
        IReadOnlyList<byte[]> responses;
        try
        {
            responses = await question.Credential
                .Respond(question.Name, question.Instruction, [.. question.Prompts], cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            driver.Answer(engine => engine.SkipCredential());
            return;
        }

        try
        {
            driver.Answer(engine => engine.RespondToPrompts(responses));
        }
        finally
        {
            foreach (byte[] response in responses)
            {
                CryptographicOperations.ZeroMemory(response);
            }
        }
    }
}
