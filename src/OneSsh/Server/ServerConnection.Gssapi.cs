using RecursiveAI.OneSsh.Gssapi;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Server;

// The security context of a gssapi-with-mic login (RFC 4462 §3). The protocol core bounds the tokens and rounds and the grace
// time bounds the whole, so a client that stops half way holds one context until the connection is closed.
internal sealed partial class ServerConnection : IDisposable
{
    private Kerberos.Acceptor? _kerberos;

    /// <summary>Releases the context of a login that did not finish. <c>RunAsync</c> calls it once no event is in hand.</summary>
    public void Dispose()
    {
        _kerberos?.Dispose();
        _kerberos = null;
    }

    private async ValueTask AcceptGssapiAsync(GssapiTokenReceived received, SshDriver driver, CancellationToken cancellationToken)
    {
        byte[]? output = null;
        string? problem = "the token is not a Kerberos token";
        if (received.IsFirst)
        {
            _kerberos?.Dispose();
            _kerberos = null;
        }

        try
        {
            if (received.IsFirst && Kerberos.IsInitialToken(received.Token.Span))
            {
                _kerberos = new Kerberos.Acceptor();
            }

            if (_kerberos is { } context)
            {
                output = context.Accept(received.Token.Span, out problem);
            }
        }
        catch (Exception e)
        {
            // Whatever the system library does with a client's bytes, the answer is a refusal.
            output = null;
            problem = e.Message;
        }

        bool complete = output is not null && _kerberos!.IsEstablished;
        await CommandAsync(
            driver,
            engine =>
            {
                if (output is null)
                {
                    engine.FailGssapi(problem!);
                }
                else
                {
                    engine.AcceptGssapiToken(output, complete);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask VerifyGssapiAsync(GssapiMicReceived received, SshDriver driver, CancellationToken cancellationToken)
    {
        string? principal = null;
        try
        {
            principal = _kerberos?.Verify(received.AuthenticationData.Span, received.Mic.Span);
        }
        catch (Exception)
        {
            // As above: no principal, so refused.
        }

        // One context proves one login.
        _kerberos?.Dispose();
        _kerberos = null;
        await CommandAsync(
            driver,
            engine =>
            {
                if (principal is null)
                {
                    engine.FailGssapi("the MIC does not verify");
                }
                else
                {
                    engine.CompleteGssapi(principal);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }
}
