using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>SSH_MSG_CHANNEL_OPEN_CONFIRMATION (RFC 4254 §5.1). Type-specific data does not exist for the channel types here.</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
/// <param name="SenderChannel">The sender's channel number.</param>
/// <param name="InitialWindowSize">The initial window.</param>
/// <param name="MaximumPacketSize">The largest data payload accepted.</param>
public sealed record ChannelOpenConfirmationMessage(uint RecipientChannel, uint SenderChannel, uint InitialWindowSize, uint MaximumPacketSize) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelOpenConfirmation;

    /// <summary>Decodes a payload.</summary>
    public static ChannelOpenConfirmationMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelOpenConfirmation,
        static (ref SshReader r) => new ChannelOpenConfirmationMessage(r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
        writer.WriteUInt32(SenderChannel);
        writer.WriteUInt32(InitialWindowSize);
        writer.WriteUInt32(MaximumPacketSize);
    }
}

/// <summary>SSH_MSG_CHANNEL_OPEN_FAILURE (RFC 4254 §5.1).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
/// <param name="Reason">The reason code.</param>
/// <param name="Description">Text for people; untrusted when received.</param>
/// <param name="LanguageTag">Usually empty.</param>
public sealed record ChannelOpenFailureMessage(uint RecipientChannel, SshChannelOpenFailureReason Reason, string Description, string LanguageTag) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelOpenFailure;

    /// <summary>Decodes a payload.</summary>
    public static ChannelOpenFailureMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelOpenFailure,
        static (ref SshReader r) => new ChannelOpenFailureMessage(r.ReadUInt32(), (SshChannelOpenFailureReason)r.ReadUInt32(), r.ReadText(), r.ReadText()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
        writer.WriteUInt32((uint)Reason);
        writer.WriteUtf8(Description);
        writer.WriteUtf8(LanguageTag);
    }
}

/// <summary>SSH_MSG_CHANNEL_WINDOW_ADJUST (RFC 4254 §5.2).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
/// <param name="BytesToAdd">How much the window grows.</param>
public sealed record ChannelWindowAdjustMessage(uint RecipientChannel, uint BytesToAdd) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelWindowAdjust;

    /// <summary>Decodes a payload.</summary>
    public static ChannelWindowAdjustMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelWindowAdjust,
        static (ref SshReader r) => new ChannelWindowAdjustMessage(r.ReadUInt32(), r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
        writer.WriteUInt32(BytesToAdd);
    }
}

/// <summary>SSH_MSG_CHANNEL_EOF (RFC 4254 §5.3).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
public sealed record ChannelEofMessage(uint RecipientChannel) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelEof;

    /// <summary>Decodes a payload.</summary>
    public static ChannelEofMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelEof,
        static (ref SshReader r) => new ChannelEofMessage(r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
    }
}

/// <summary>SSH_MSG_CHANNEL_CLOSE (RFC 4254 §5.3).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
public sealed record ChannelCloseMessage(uint RecipientChannel) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelClose;

    /// <summary>Decodes a payload.</summary>
    public static ChannelCloseMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelClose,
        static (ref SshReader r) => new ChannelCloseMessage(r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
    }
}

/// <summary>SSH_MSG_CHANNEL_SUCCESS (RFC 4254 §5.4).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
public sealed record ChannelSuccessMessage(uint RecipientChannel) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelSuccess;

    /// <summary>Decodes a payload.</summary>
    public static ChannelSuccessMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelSuccess,
        static (ref SshReader r) => new ChannelSuccessMessage(r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
    }
}

/// <summary>SSH_MSG_CHANNEL_FAILURE (RFC 4254 §5.4).</summary>
/// <param name="RecipientChannel">The receiver's channel number.</param>
public sealed record ChannelFailureMessage(uint RecipientChannel) : ISshMessage
{
    /// <inheritdoc/>
    public SshMessageNumber Number => SshMessageNumber.ChannelFailure;

    /// <summary>Decodes a payload.</summary>
    public static ChannelFailureMessage Read(ReadOnlySpan<byte> payload) => Codec.Decode(payload, SshMessageNumber.ChannelFailure,
        static (ref SshReader r) => new ChannelFailureMessage(r.ReadUInt32()));

    /// <inheritdoc/>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(Number);
        writer.WriteUInt32(RecipientChannel);
    }
}
