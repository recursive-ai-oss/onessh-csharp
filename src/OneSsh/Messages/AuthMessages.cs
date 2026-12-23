using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>The method-specific part of <see cref="UserAuthRequestMessage"/>.</summary>
public abstract record AuthMethodData
{
    private protected AuthMethodData()
    {
    }

    /// <summary>The method name sent on the wire.</summary>
    public abstract string MethodName { get; }

    internal abstract void WriteFields(SshWriter writer);
}

/// <summary>The <c>none</c> method (RFC 4252 §5.2).</summary>
public sealed record NoneAuthMethod : AuthMethodData
{
    /// <inheritdoc/>
    public override string MethodName => "none";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>The <c>password</c> method (RFC 4252 §8). The byte arrays hold secrets: call <see cref="Wipe"/> when done.</summary>
public sealed record PasswordAuthMethod : AuthMethodData
{
    /// <summary>Creates the method data. The arrays are kept, not copied.</summary>
    public PasswordAuthMethod(byte[] password, byte[]? newPassword = null)
    {
        ArgumentNullException.ThrowIfNull(password);
        Password = password;
        NewPassword = newPassword;
    }

    /// <summary>The password, UTF-8.</summary>
    public byte[] Password { get; }

    /// <summary>The new password of a change request, or null.</summary>
    public byte[]? NewPassword { get; }

    /// <inheritdoc/>
    public override string MethodName => "password";

    /// <summary>Zeroes both passwords.</summary>
    public void Wipe()
    {
        CryptographicOperations.ZeroMemory(Password);
        CryptographicOperations.ZeroMemory(NewPassword);
    }

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteBoolean(NewPassword is not null);
        writer.WriteString(Password);
        if (NewPassword is not null)
        {
            writer.WriteString(NewPassword);
        }
    }
}

/// <summary>The <c>publickey</c> method (RFC 4252 §7), or <c>publickey-hostbound-v00@openssh.com</c> (<c>PROTOCOL</c> §3.1) when
/// <see cref="ServerHostKey"/> is set.</summary>
/// <param name="Algorithm">The signature algorithm name.</param>
/// <param name="PublicKey">The public key or certificate blob.</param>
/// <param name="Signature">The signature, or null to ask whether the key would be accepted.</param>
/// <param name="ServerHostKey">The server's host key blob for the host-bound method, or null.</param>
public sealed record PublicKeyAuthMethod(string Algorithm, ReadOnlyMemory<byte> PublicKey, ReadOnlyMemory<byte>? Signature = null, ReadOnlyMemory<byte>? ServerHostKey = null)
    : AuthMethodData
{
    internal const string Plain = "publickey";
    internal const string HostBound = "publickey-hostbound-v00@openssh.com";

    /// <inheritdoc/>
    public override string MethodName => ServerHostKey is null ? Plain : HostBound;

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteBoolean(Signature is not null);
        writer.WriteString(Algorithm);
        writer.WriteString(PublicKey.Span);
        if (ServerHostKey is { } hostKey)
        {
            writer.WriteString(hostKey.Span);
        }

        if (Signature is { } signature)
        {
            writer.WriteString(signature.Span);
        }
    }
}

/// <summary>The <c>keyboard-interactive</c> method (RFC 4256 §3.1).</summary>
/// <param name="LanguageTag">Usually empty.</param>
/// <param name="Submethods">A hint, usually empty.</param>
public sealed record KeyboardInteractiveAuthMethod(string LanguageTag = "", string Submethods = "") : AuthMethodData
{
    /// <inheritdoc/>
    public override string MethodName => "keyboard-interactive";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(LanguageTag);
        writer.WriteUtf8(Submethods);
    }
}

/// <summary>The <c>hostbased</c> method (RFC 4252 §9).</summary>
/// <param name="Algorithm">The signature algorithm name.</param>
/// <param name="HostKey">The client host's key or certificate blob.</param>
/// <param name="ClientHostName">The client host's fully qualified name.</param>
/// <param name="ClientUserName">The user name on the client host.</param>
/// <param name="Signature">The signature made with the client host key.</param>
public sealed record HostBasedAuthMethod(string Algorithm, ReadOnlyMemory<byte> HostKey, string ClientHostName, string ClientUserName, ReadOnlyMemory<byte> Signature)
    : AuthMethodData
{
    /// <inheritdoc/>
    public override string MethodName => "hostbased";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteString(Algorithm);
        writer.WriteString(HostKey.Span);
        writer.WriteUtf8(ClientHostName);
        writer.WriteUtf8(ClientUserName);
        writer.WriteString(Signature.Span);
    }
}

/// <summary>The <c>gssapi-with-mic</c> method (RFC 4462 §3.2).</summary>
/// <param name="Mechanisms">DER-encoded object identifiers, preferred first.</param>
public sealed record GssapiWithMicAuthMethod(IReadOnlyList<ReadOnlyMemory<byte>> Mechanisms) : AuthMethodData
{
    /// <inheritdoc/>
    public override string MethodName => "gssapi-with-mic";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUInt32((uint)Mechanisms.Count);
        foreach (ReadOnlyMemory<byte> mechanism in Mechanisms)
        {
            writer.WriteString(mechanism.Span);
        }
    }
}

/// <summary>A method this library does not implement; the server answers it with a failure.</summary>
/// <param name="Name">The method name.</param>
/// <param name="Data">The unparsed method fields.</param>
public sealed record UnknownAuthMethod(string Name, ReadOnlyMemory<byte> Data) : AuthMethodData
{
    /// <inheritdoc/>
    public override string MethodName => Name;

    internal override void WriteFields(SshWriter writer) => writer.WriteRaw(Data.Span);
}

/// <summary>SSH_MSG_USERAUTH_REQUEST (RFC 4252 §5).</summary>
/// <param name="UserName">The user name, UTF-8.</param>
/// <param name="ServiceName">Normally <c>ssh-connection</c>.</param>
/// <param name="Method">The method and its fields.</param>
public sealed record UserAuthRequestMessage(string UserName, string ServiceName, AuthMethodData Method) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthRequest;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthRequestMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthRequest,
        static (ref SshReader r) =>
        {
            string user = r.ReadUtf8();
            string service = r.ReadAscii();
            string name = r.ReadAscii();
            return new UserAuthRequestMessage(user, service, ReadMethod(name, ref r));
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUtf8(UserName);
        writer.WriteString(ServiceName);
        writer.WriteString(Method.MethodName);
        Method.WriteFields(writer);
    }

    private static AuthMethodData ReadMethod(string name, ref SshReader r)
    {
        switch (name)
        {
            case "none":
                return new NoneAuthMethod();
            case "password":
                bool change = r.ReadBoolean();
                byte[] password = r.ReadBytes();
                return new PasswordAuthMethod(password, change ? r.ReadBytes() : null);
            case PublicKeyAuthMethod.Plain:
            case PublicKeyAuthMethod.HostBound:
                bool signed = r.ReadBoolean();
                string algorithm = r.ReadAscii();
                byte[] key = r.ReadBytes();
                ReadOnlyMemory<byte>? hostKey = null;
                if (name == PublicKeyAuthMethod.HostBound)
                {
                    hostKey = r.ReadBytes();
                }

                ReadOnlyMemory<byte>? signature = null;
                if (signed)
                {
                    signature = r.ReadBytes();
                }

                return new PublicKeyAuthMethod(algorithm, key, signature, hostKey);
            case "keyboard-interactive":
                return new KeyboardInteractiveAuthMethod(r.ReadText(), r.ReadUtf8());
            case "hostbased":
                return new HostBasedAuthMethod(r.ReadAscii(), r.ReadBytes(), r.ReadUtf8(), r.ReadUtf8(), r.ReadBytes());
            case "gssapi-with-mic":
                var mechanisms = new ReadOnlyMemory<byte>[r.ReadCount(4)];
                for (int i = 0; i < mechanisms.Length; i++)
                {
                    mechanisms[i] = r.ReadBytes();
                }

                return new GssapiWithMicAuthMethod(mechanisms);
            default:
                return new UnknownAuthMethod(name, r.ReadRest());
        }
    }
}

/// <summary>SSH_MSG_USERAUTH_FAILURE (RFC 4252 §5.1).</summary>
/// <param name="MethodsThatCanContinue">The methods the client may still try.</param>
/// <param name="PartialSuccess">True when the request succeeded but more authentication is needed.</param>
public sealed record UserAuthFailureMessage(IReadOnlyList<string> MethodsThatCanContinue, bool PartialSuccess) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthFailure;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthFailureMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthFailure,
        static (ref SshReader r) => new UserAuthFailureMessage(r.ReadNameList(), r.ReadBoolean()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteNameList(MethodsThatCanContinue);
        writer.WriteBoolean(PartialSuccess);
    }
}

/// <summary>SSH_MSG_USERAUTH_SUCCESS (RFC 4252 §5.1).</summary>
public sealed record UserAuthSuccessMessage : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthSuccess;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthSuccessMessage Read(ReadOnlySpan<byte> payload) =>
        Codec.Decode(payload, SshMessageNumber.UserAuthSuccess, static (ref SshReader _) => new UserAuthSuccessMessage());

    /// <inheritdoc/>
    public void Write(SshWriter writer) => writer.WriteNumber(Number);
}

/// <summary>SSH_MSG_USERAUTH_BANNER (RFC 4252 §5.4).</summary>
/// <param name="Message">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">Usually empty.</param>
public sealed record UserAuthBannerMessage(string Message, string LanguageTag = "") : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthBanner;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthBannerMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthBanner,
        static (ref SshReader r) => new UserAuthBannerMessage(r.ReadText(), r.ReadText()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUtf8(Message);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>SSH_MSG_USERAUTH_PK_OK (RFC 4252 §7).</summary>
/// <param name="Algorithm">The algorithm from the request.</param>
/// <param name="PublicKey">The key blob from the request.</param>
public sealed record UserAuthPkOkMessage(string Algorithm, ReadOnlyMemory<byte> PublicKey) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthPkOk;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthPkOkMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthPkOk,
        static (ref SshReader r) => new UserAuthPkOkMessage(r.ReadAscii(), r.ReadBytes()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteString(Algorithm);
        writer.WriteString(PublicKey.Span);
    }
}

/// <summary>SSH_MSG_USERAUTH_PASSWD_CHANGEREQ (RFC 4252 §8).</summary>
/// <param name="Prompt">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">Usually empty.</param>
public sealed record UserAuthPasswdChangeReqMessage(string Prompt, string LanguageTag = "") : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthPasswdChangeReq;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthPasswdChangeReqMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthPasswdChangeReq,
        static (ref SshReader r) => new UserAuthPasswdChangeReqMessage(r.ReadText(), r.ReadText()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUtf8(Prompt);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>One prompt of a keyboard-interactive request.</summary>
/// <param name="Prompt">The prompt text; untrusted when received.</param>
/// <param name="Echo">False when the answer is a secret.</param>
public sealed record SshPrompt(string Prompt, bool Echo);

/// <summary>SSH_MSG_USERAUTH_INFO_REQUEST (RFC 4256 §3.2).</summary>
/// <param name="Name">A title.</param>
/// <param name="Instruction">Instructions.</param>
/// <param name="LanguageTag">Usually empty.</param>
/// <param name="Prompts">At most 64 prompts are accepted.</param>
public sealed record UserAuthInfoRequestMessage(string Name, string Instruction, string LanguageTag, IReadOnlyList<SshPrompt> Prompts) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthInfoRequest;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthInfoRequestMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthInfoRequest,
        static (ref SshReader r) =>
        {
            string name = r.ReadText();
            string instruction = r.ReadText();
            string language = r.ReadText();
            var prompts = new SshPrompt[r.ReadCount(5)];
            for (int i = 0; i < prompts.Length; i++)
            {
                prompts[i] = new SshPrompt(r.ReadText(), r.ReadBoolean());
            }

            return new UserAuthInfoRequestMessage(name, instruction, language, prompts);
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUtf8(Name);
        writer.WriteUtf8(Instruction);
        writer.WriteUtf8(LanguageTag);
        writer.WriteUInt32((uint)Prompts.Count);
        foreach (SshPrompt prompt in Prompts)
        {
            writer.WriteUtf8(prompt.Prompt);
            writer.WriteBoolean(prompt.Echo);
        }
    }
}

/// <summary>SSH_MSG_USERAUTH_INFO_RESPONSE (RFC 4256 §3.4). The responses may be secrets: call <see cref="Wipe"/> when done.</summary>
/// <param name="Responses">UTF-8 answers in prompt order.</param>
public sealed record UserAuthInfoResponseMessage(IReadOnlyList<byte[]> Responses) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.UserAuthInfoResponse;

    /// <summary>Decodes a payload.</summary>
    public static UserAuthInfoResponseMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.UserAuthInfoResponse,
        static (ref SshReader r) =>
        {
            var responses = new byte[r.ReadCount(4)][];
            for (int i = 0; i < responses.Length; i++)
            {
                responses[i] = r.ReadBytes();
            }

            return new UserAuthInfoResponseMessage(responses);
        });

    /// <summary>Zeroes the responses.</summary>
    public void Wipe()
    {
        foreach (byte[] response in Responses)
        {
            CryptographicOperations.ZeroMemory(response);
        }
    }

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32((uint)Responses.Count);
        foreach (byte[] response in Responses)
        {
            writer.WriteString(response);
        }
    }
}
