using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>The type-specific part of a channel request.</summary>
public abstract record ChannelRequest
{
    private protected ChannelRequest()
    {
    }

    /// <summary>The request type name.</summary>
    public abstract string RequestType { get; }

    internal abstract void WriteFields(SshWriter writer);
}

/// <summary>A pseudo-terminal request (RFC 4254 §6.2).</summary>
/// <param name="Terminal">The TERM value. Default <c>xterm</c>, so that <c>new PtyRequest()</c> is an 80 by 24 terminal.</param>
/// <param name="Columns">Width in characters.</param>
/// <param name="Rows">Height in rows.</param>
/// <param name="WidthPixels">Width in pixels, or zero.</param>
/// <param name="HeightPixels">Height in pixels, or zero.</param>
/// <param name="Modes">Encoded terminal modes; see <see cref="SshTerminalModes"/>.</param>
public sealed record PtyRequest(
    string Terminal = "xterm", uint Columns = 80, uint Rows = 24, uint WidthPixels = 0, uint HeightPixels = 0, ReadOnlyMemory<byte> Modes = default)
    : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "pty-req";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Terminal);
        writer.WriteUInt32(Columns);
        writer.WriteUInt32(Rows);
        writer.WriteUInt32(WidthPixels);
        writer.WriteUInt32(HeightPixels);
        writer.WriteString(Modes.Span);
    }
}

/// <summary>An X11 forwarding request (RFC 4254 §6.3.1).</summary>
/// <param name="SingleConnection">Forward only one connection.</param>
/// <param name="AuthProtocol">For example <c>MIT-MAGIC-COOKIE-1</c>.</param>
/// <param name="AuthCookie">The fake cookie in hexadecimal.</param>
/// <param name="ScreenNumber">The screen.</param>
public sealed record X11Request(bool SingleConnection, string AuthProtocol, string AuthCookie, uint ScreenNumber) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "x11-req";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteBoolean(SingleConnection);
        writer.WriteString(AuthProtocol);
        writer.WriteString(AuthCookie);
        writer.WriteUInt32(ScreenNumber);
    }
}

/// <summary>Sets an environment variable (RFC 4254 §6.4).</summary>
/// <param name="Name">The variable name.</param>
/// <param name="Value">The value.</param>
public sealed record EnvRequest(string Name, string Value) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "env";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Name);
        writer.WriteUtf8(Value);
    }
}

/// <summary>Starts the user's shell (RFC 4254 §6.5).</summary>
public sealed record ShellRequest : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "shell";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>Runs a command (RFC 4254 §6.5). The command is an SSH string: any bytes, carried unchanged in both directions.</summary>
/// <param name="Command">The command line as it is on the wire, normally UTF-8.</param>
public sealed record ExecRequest(ReadOnlyMemory<byte> Command) : ChannelRequest
{
    /// <summary>A command given as text, sent as UTF-8 exactly as given.</summary>
    public ExecRequest(string command)
        : this(Codec.Utf8Bytes(command))
    {
    }

    /// <inheritdoc/>
    public override string RequestType => "exec";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteString(Command.Span);
    }
}

/// <summary>Starts a named subsystem (RFC 4254 §6.5).</summary>
/// <param name="Name">The subsystem, for example <c>sftp</c>.</param>
public sealed record SubsystemRequest(string Name) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "subsystem";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUtf8(Name);
    }
}

/// <summary>The terminal size changed (RFC 4254 §6.7).</summary>
/// <param name="Columns">Width in characters.</param>
/// <param name="Rows">Height in rows.</param>
/// <param name="WidthPixels">Width in pixels, or zero.</param>
/// <param name="HeightPixels">Height in pixels, or zero.</param>
public sealed record WindowChangeRequest(uint Columns, uint Rows, uint WidthPixels, uint HeightPixels) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "window-change";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUInt32(Columns);
        writer.WriteUInt32(Rows);
        writer.WriteUInt32(WidthPixels);
        writer.WriteUInt32(HeightPixels);
    }
}

/// <summary>Local flow control (RFC 4254 §6.8).</summary>
/// <param name="ClientCanDo">True when the client may do local flow control.</param>
public sealed record XonXoffRequest(bool ClientCanDo) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "xon-xoff";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteBoolean(ClientCanDo);
    }
}

/// <summary>Delivers a signal (RFC 4254 §6.9).</summary>
/// <param name="Signal">The signal name without SIG.</param>
public sealed record SignalRequest(string Signal) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "signal";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteString(Signal);
    }
}

/// <summary>The command's exit status (RFC 4254 §6.10).</summary>
/// <param name="Status">The exit status.</param>
public sealed record ExitStatusRequest(uint Status) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "exit-status";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUInt32(Status);
    }
}

/// <summary>The command was ended by a signal (RFC 4254 §6.10).</summary>
/// <param name="Signal">The signal name without SIG.</param>
/// <param name="CoreDumped">True when a core was dumped.</param>
/// <param name="ErrorMessage">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">Usually empty.</param>
public sealed record ExitSignalRequest(string Signal, bool CoreDumped, string ErrorMessage, string LanguageTag) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "exit-signal";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteString(Signal);
        writer.WriteBoolean(CoreDumped);
        writer.WriteUtf8(ErrorMessage);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>A serial break (RFC 4335).</summary>
/// <param name="LengthMilliseconds">The break length.</param>
public sealed record BreakRequest(uint LengthMilliseconds) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "break";

    internal override void WriteFields(SshWriter writer)
    {
        writer.WriteUInt32(LengthMilliseconds);
    }
}

/// <summary>The sender accepts no more data on the channel (<c>PROTOCOL</c> §2.1).</summary>
public sealed record EndOfWriteRequest : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "eow@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>Asks for agent forwarding.</summary>
public sealed record AuthAgentRequest : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => "auth-agent-req@openssh.com";

    internal override void WriteFields(SshWriter writer)
    {
    }
}

/// <summary>A request this library does not implement; it is answered with a failure.</summary>
/// <param name="Name">The name received.</param>
/// <param name="Data">The unparsed fields.</param>
public sealed record UnknownChannelRequest(string Name, ReadOnlyMemory<byte> Data) : ChannelRequest
{
    /// <inheritdoc/>
    public override string RequestType => Name;

    internal override void WriteFields(SshWriter writer) => writer.WriteRaw(Data.Span);
}

/// <summary>SSH_MSG_CHANNEL_REQUEST (RFC 4254 §5.4).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
/// <param name="WantReply">True when a success or failure reply is wanted.</param>
/// <param name="Request">The request type and its fields.</param>
public sealed record ChannelRequestMessage(uint RecipientChannel, bool WantReply, ChannelRequest Request) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelRequest;

    /// <summary>Decodes a payload.</summary>
    public static ChannelRequestMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelRequest,
        static (ref SshReader r) =>
        {
            uint channel = r.ReadUInt32();
            string type = r.ReadAscii();
            bool wantReply = r.ReadBoolean();
            return new ChannelRequestMessage(channel, wantReply, ReadFields(type, ref r));
        });

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
        writer.WriteString(Request.RequestType);
        writer.WriteBoolean(WantReply);
        Request.WriteFields(writer);
    }

    // The longest name of RFC 4254 §6.10 has six letters. A longer one is cut, so that a queue of signals holds little.
    private const int MaxSignalName = 64;

    private static string SignalName(string name) => name.Length <= MaxSignalName ? name : name[..MaxSignalName];

    private static ChannelRequest ReadFields(string name, ref SshReader r) => name switch
    {
        "pty-req" => new PtyRequest(r.ReadUtf8(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), r.ReadBytes()),
        "x11-req" => new X11Request(r.ReadBoolean(), r.ReadAscii(), r.ReadAscii(), r.ReadUInt32()),
        "env" => new EnvRequest(r.ReadUtf8(), r.ReadUtf8()),
        "shell" => new ShellRequest(),
        "exec" => new ExecRequest(r.ReadBytes()),
        "subsystem" => new SubsystemRequest(r.ReadUtf8()),
        "window-change" => new WindowChangeRequest(r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32()),
        "xon-xoff" => new XonXoffRequest(r.ReadBoolean()),
        "signal" => new SignalRequest(SignalName(r.ReadAscii())),
        "exit-status" => new ExitStatusRequest(r.ReadUInt32()),
        "exit-signal" => new ExitSignalRequest(SignalName(r.ReadAscii()), r.ReadBoolean(), r.ReadText(), r.ReadText()),
        "break" => new BreakRequest(r.ReadUInt32()),
        "eow@openssh.com" => new EndOfWriteRequest(),
        "auth-agent-req@openssh.com" => new AuthAgentRequest(),
        _ => new UnknownChannelRequest(name, r.ReadRest()),
    };
}
