using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Security.Principal;

namespace RecursiveAI.OneSsh.Gssapi;

/// <summary>Kerberos 5 as a GSS-API mechanism, through <see cref="NegotiateAuthentication"/>.</summary>
internal static class Kerberos
{
    private const string Package = "Kerberos";

    /// <summary>The longest token taken from a peer. A ticket with a large authorization payload stays well under it.</summary>
    public const int MaxTokenBytes = 64 * 1024;

    /// <summary>The most tokens a peer may send in one exchange. Kerberos needs one each way.</summary>
    public const int MaxRounds = 8;

    /// <summary>1.2.840.113554.1.2.2 (RFC 1964), DER-encoded with its tag and length as RFC 4462 §3.2 asks.</summary>
    public static ReadOnlyMemory<byte> Mechanism { get; } = new byte[] { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };

    public static bool IsSupported =>
        OperatingSystem.IsWindows()
        || (OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        || (OperatingSystem.IsMacOS() && !OperatingSystem.IsMacCatalyst());

    private static string Requirement => OperatingSystem.IsLinux()
        ? "Kerberos needs the system's GSS-API library, libgssapi_krb5.so.2 (package libgssapi-krb5-2 or krb5-libs)."
        : "Kerberos is not available on this system.";

    /// <summary>Whether a token is framed as the first token of a Kerberos context (RFC 2743 §3.1). The system library would
    /// also take other mechanisms, SPNEGO and NTLM among them, which must not get in under this one's name.</summary>
    public static bool IsInitialToken(ReadOnlySpan<byte> token)
    {
        if (token.Length < 2 || token[0] != 0x60)
        {
            return false;
        }

        // A DER length: one byte, or a count of the bytes that follow.
        int header = token[1] < 0x80 ? 2 : 2 + (token[1] & 0x7F);
        return header <= 6 && token.Length > header && token[header..].StartsWith(Mechanism.Span);
    }

    /// <summary>Loads the system library, which no call before the first context does.</summary>
    /// <exception cref="PlatformNotSupportedException">There is none, or the system has no Kerberos.</exception>
    public static void EnsureAvailable()
    {
        using var probe = new Acceptor();
        probe.Accept([0x60, 0x00], out _);
    }

    private static PlatformNotSupportedException Unavailable(Exception? cause) => new PlatformNotSupportedException(Requirement, cause);

    // A missing library shows up as a type that will not initialize.
    private static bool IsLoadFailure(Exception e) =>
        e is TypeInitializationException or DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException;

    private static byte[]? Step(NegotiateAuthentication context, ReadOnlySpan<byte> input, out NegotiateAuthenticationStatusCode status)
    {
        try
        {
            return context.GetOutgoingBlob(input, out status);
        }
        catch (Exception e) when (IsLoadFailure(e))
        {
            throw Unavailable(e);
        }
    }

    private static NegotiateAuthentication Create(Func<NegotiateAuthentication> create)
    {
        if (!IsSupported)
        {
            throw Unavailable(null);
        }

        try
        {
            return create();
        }
        catch (Exception e) when (IsLoadFailure(e))
        {
            throw Unavailable(e);
        }
    }

    /// <summary>The client's side of one context, with the process's own ticket.</summary>
    public sealed class Initiator(string targetName, bool delegateCredentials) : IDisposable
    {
        private readonly NegotiateAuthentication _context = Create(() => new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
        {
            Package = Package,
            TargetName = targetName,
            Credential = CredentialCache.DefaultNetworkCredentials,
            RequiredProtectionLevel = ProtectionLevel.Sign,
            AllowedImpersonationLevel = delegateCredentials ? TokenImpersonationLevel.Delegation : TokenImpersonationLevel.Identification,

            // RFC 4462 §3.4 says this SHOULD be off, but sshd then refuses the login (observed against OpenSSH 10.6).
            RequireMutualAuthentication = true,
        }));

        /// <summary>One step. <paramref name="complete"/> says whether the context is established. Asking the KDC for a ticket
        /// may block.</summary>
        /// <returns>The token to send, possibly empty; or null when the step failed, with the reason.</returns>
        public byte[]? Initiate(ReadOnlySpan<byte> input, out bool complete, out string? problem)
        {
            // IsAuthenticated is true after a failed step too, so only the status is believed.
            byte[]? output = Step(_context, input, out NegotiateAuthenticationStatusCode status);
            complete = status == NegotiateAuthenticationStatusCode.Completed;
            problem = null;
            if (status is not (NegotiateAuthenticationStatusCode.Completed or NegotiateAuthenticationStatusCode.ContinueNeeded))
            {
                problem = status == NegotiateAuthenticationStatusCode.UnknownCredentials
                    ? "there is no Kerberos ticket (run kinit)"
                    : $"{status} for {targetName}; the ticket may have expired, or the KDC may be unreachable or not know this service in your realm";
                return null;
            }

            if (complete && !_context.IsSigned)
            {
                problem = "the context cannot protect a message";
                return null;
            }

            return output ?? [];
        }

        public byte[] Sign(ReadOnlySpan<byte> data)
        {
            var mic = new ArrayBufferWriter<byte>();
            _context.ComputeIntegrityCheck(data, mic);
            return mic.WrittenSpan.ToArray();
        }

        public void Dispose() => _context.Dispose();
    }

    /// <summary>The server's side of one context, with the keys the system gives the process.</summary>
    public sealed class Acceptor : IDisposable
    {
        private readonly NegotiateAuthentication _context = Create(() => new NegotiateAuthentication(new NegotiateAuthenticationServerOptions
        {
            Package = Package,
            RequiredProtectionLevel = ProtectionLevel.Sign,
        }));

        private bool _established;

        /// <summary>One step with the client's token.</summary>
        /// <returns>The token to send, possibly empty; or null when the client is refused, with the reason.</returns>
        public byte[]? Accept(ReadOnlySpan<byte> input, out string? problem)
        {
            byte[]? output = Step(_context, input, out NegotiateAuthenticationStatusCode status);
            _established = status == NegotiateAuthenticationStatusCode.Completed && _context.IsSigned;
            if (_established || status == NegotiateAuthenticationStatusCode.ContinueNeeded)
            {
                problem = null;
                return output ?? [];
            }

            problem = status == NegotiateAuthenticationStatusCode.UnknownCredentials
                ? "the server has no Kerberos key"
                : $"the Kerberos token was refused ({status})";
            return null;
        }

        public bool IsEstablished => _established;

        /// <summary>The client's principal when <paramref name="mic"/> is its integrity check over <paramref name="data"/>;
        /// null otherwise.</summary>
        public string? Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> mic)
        {
            if (!_established || mic.IsEmpty || !_context.VerifyIntegrityCheck(data, mic))
            {
                return null;
            }

            IIdentity identity = _context.RemoteIdentity;
            string? name = identity.Name;
            (identity as IDisposable)?.Dispose();
            return string.IsNullOrEmpty(name) ? null : name;
        }

        public void Dispose() => _context.Dispose();
    }
}
