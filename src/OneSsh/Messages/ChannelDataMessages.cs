using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Messages;

/// <summary>SSH_MSG_CHANNEL_DATA (RFC 4254 §5.2). A view over the packet, so bulk data is not copied.</summary>
public readonly ref struct ChannelDataMessage
{
    /// <summary>Creates the message.</summary>
    public ChannelDataMessage(uint recipientChannel, ReadOnlySpan<byte> data)
    {
        RecipientChannel = recipientChannel;
        Data = data;
    }

    /// <summary>The receiver's channel number.</summary>
    public uint RecipientChannel { get; }

    /// <summary>The bytes, valid as long as the payload they were read from.</summary>
    public ReadOnlySpan<byte> Data { get; }

    /// <summary>Decodes a payload.</summary>
    public static ChannelDataMessage Read(ReadOnlySpan<byte> payload)
    {
        try
        {
            SshReader r = Codec.Open(payload, SshMessageNumber.ChannelData);
            var message = new ChannelDataMessage(r.ReadUInt32(), r.ReadString());
            r.ThrowIfNotEmpty();
            return message;
        }
        catch (SshParseException ex)
        {
            throw Codec.Malformed(SshMessageNumber.ChannelData, ex);
        }
    }

    /// <summary>Appends the payload, message number first.</summary>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(SshMessageNumber.ChannelData);
        writer.WriteUInt32(RecipientChannel);
        writer.WriteString(Data);
    }
}

/// <summary>SSH_MSG_CHANNEL_EXTENDED_DATA (RFC 4254 §5.2).</summary>
public readonly ref struct ChannelExtendedDataMessage
{
    /// <summary>The data type code of standard error.</summary>
    public const uint StandardError = 1;

    /// <summary>Creates the message.</summary>
    public ChannelExtendedDataMessage(uint recipientChannel, uint dataTypeCode, ReadOnlySpan<byte> data)
    {
        RecipientChannel = recipientChannel;
        DataTypeCode = dataTypeCode;
        Data = data;
    }

    /// <summary>The receiver's channel number.</summary>
    public uint RecipientChannel { get; }

    /// <summary>The kind of data; 1 is standard error.</summary>
    public uint DataTypeCode { get; }

    /// <summary>The bytes, valid as long as the payload they were read from.</summary>
    public ReadOnlySpan<byte> Data { get; }

    /// <summary>Decodes a payload.</summary>
    public static ChannelExtendedDataMessage Read(ReadOnlySpan<byte> payload)
    {
        try
        {
            SshReader r = Codec.Open(payload, SshMessageNumber.ChannelExtendedData);
            var message = new ChannelExtendedDataMessage(r.ReadUInt32(), r.ReadUInt32(), r.ReadString());
            r.ThrowIfNotEmpty();
            return message;
        }
        catch (SshParseException ex)
        {
            throw Codec.Malformed(SshMessageNumber.ChannelExtendedData, ex);
        }
    }

    /// <summary>Appends the payload, message number first.</summary>
    public void Write(SshWriter writer)
    {
        writer.WriteNumber(SshMessageNumber.ChannelExtendedData);
        writer.WriteUInt32(RecipientChannel);
        writer.WriteUInt32(DataTypeCode);
        writer.WriteString(Data);
    }
}
