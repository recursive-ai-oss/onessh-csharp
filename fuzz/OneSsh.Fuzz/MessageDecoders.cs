using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Messages;

namespace OneSsh.Fuzz;

/// <summary>Every message decoder, shared by the fuzz target and the codec tests.</summary>
internal static class MessageDecoders
{
    public delegate ISshMessage Decoder(ReadOnlySpan<byte> payload);

    public static readonly (SshMessageNumber Number, Decoder Decode)[] All =
    [
        (SshMessageNumber.Disconnect, static p => DisconnectMessage.Read(p)),
        (SshMessageNumber.Ignore, static p => IgnoreMessage.Read(p)),
        (SshMessageNumber.Unimplemented, static p => UnimplementedMessage.Read(p)),
        (SshMessageNumber.Debug, static p => DebugMessage.Read(p)),
        (SshMessageNumber.ServiceRequest, static p => ServiceRequestMessage.Read(p)),
        (SshMessageNumber.ServiceAccept, static p => ServiceAcceptMessage.Read(p)),
        (SshMessageNumber.ExtInfo, static p => ExtInfoMessage.Read(p)),
        (SshMessageNumber.NewCompress, static p => NewCompressMessage.Read(p)),
        (SshMessageNumber.Ping, static p => PingMessage.Read(p)),
        (SshMessageNumber.Pong, static p => PongMessage.Read(p)),
        (SshMessageNumber.KexInit, static p => KexInitMessage.Read(p)),
        (SshMessageNumber.NewKeys, static p => NewKeysMessage.Read(p)),
        (SshMessageNumber.KexEcdhInit, static p => KexEcdhInitMessage.Read(p)),
        (SshMessageNumber.KexEcdhReply, static p => KexEcdhReplyMessage.Read(p)),
        (SshMessageNumber.KexDhInit, static p => KexDhInitMessage.Read(p)),
        (SshMessageNumber.KexDhReply, static p => KexDhReplyMessage.Read(p)),
        (SshMessageNumber.KexDhGexRequest, static p => KexDhGexRequestMessage.Read(p)),
        (SshMessageNumber.KexDhGexRequestOld, static p => KexDhGexRequestOldMessage.Read(p)),
        (SshMessageNumber.KexDhGexGroup, static p => KexDhGexGroupMessage.Read(p)),
        (SshMessageNumber.KexDhGexInit, static p => KexDhGexInitMessage.Read(p)),
        (SshMessageNumber.KexDhGexReply, static p => KexDhGexReplyMessage.Read(p)),
        (SshMessageNumber.UserAuthRequest, static p => UserAuthRequestMessage.Read(p)),
        (SshMessageNumber.UserAuthFailure, static p => UserAuthFailureMessage.Read(p)),
        (SshMessageNumber.UserAuthSuccess, static p => UserAuthSuccessMessage.Read(p)),
        (SshMessageNumber.UserAuthBanner, static p => UserAuthBannerMessage.Read(p)),
        (SshMessageNumber.UserAuthPkOk, static p => UserAuthPkOkMessage.Read(p)),
        (SshMessageNumber.UserAuthPasswdChangeReq, static p => UserAuthPasswdChangeReqMessage.Read(p)),
        (SshMessageNumber.UserAuthInfoRequest, static p => UserAuthInfoRequestMessage.Read(p)),
        (SshMessageNumber.UserAuthInfoResponse, static p => UserAuthInfoResponseMessage.Read(p)),
        (SshMessageNumber.UserAuthGssapiResponse, static p => UserAuthGssapiResponseMessage.Read(p)),
        (SshMessageNumber.UserAuthGssapiToken, static p => UserAuthGssapiTokenMessage.Read(p)),
        (SshMessageNumber.UserAuthGssapiExchangeComplete, static p => UserAuthGssapiExchangeCompleteMessage.Read(p)),
        (SshMessageNumber.UserAuthGssapiError, static p => UserAuthGssapiErrorMessage.Read(p)),
        (SshMessageNumber.UserAuthGssapiErrorToken, static p => UserAuthGssapiErrorTokenMessage.Read(p)),
        (SshMessageNumber.UserAuthGssapiMic, static p => UserAuthGssapiMicMessage.Read(p)),
        (SshMessageNumber.GlobalRequest, static p => GlobalRequestMessage.Read(p)),
        (SshMessageNumber.RequestSuccess, static p => RequestSuccessMessage.Read(p)),
        (SshMessageNumber.RequestFailure, static p => RequestFailureMessage.Read(p)),
        (SshMessageNumber.ChannelOpen, static p => ChannelOpenMessage.Read(p)),
        (SshMessageNumber.ChannelOpenConfirmation, static p => ChannelOpenConfirmationMessage.Read(p)),
        (SshMessageNumber.ChannelOpenFailure, static p => ChannelOpenFailureMessage.Read(p)),
        (SshMessageNumber.ChannelWindowAdjust, static p => ChannelWindowAdjustMessage.Read(p)),
        (SshMessageNumber.ChannelData, static p =>
        {
            ChannelDataMessage m = ChannelDataMessage.Read(p);
            return new Data(m.RecipientChannel, null, m.Data.ToArray());
        }),
        (SshMessageNumber.ChannelExtendedData, static p =>
        {
            ChannelExtendedDataMessage m = ChannelExtendedDataMessage.Read(p);
            return new Data(m.RecipientChannel, m.DataTypeCode, m.Data.ToArray());
        }),
        (SshMessageNumber.ChannelEof, static p => ChannelEofMessage.Read(p)),
        (SshMessageNumber.ChannelClose, static p => ChannelCloseMessage.Read(p)),
        (SshMessageNumber.ChannelRequest, static p => ChannelRequestMessage.Read(p)),
        (SshMessageNumber.ChannelSuccess, static p => ChannelSuccessMessage.Read(p)),
        (SshMessageNumber.ChannelFailure, static p => ChannelFailureMessage.Read(p)),
    ];

    /// <summary>Stands in for the two ref struct data messages.</summary>
    public sealed record Data(uint Channel, uint? Type, byte[] Bytes) : ISshMessage
    {
        public SshMessageNumber Number => Type is null ? SshMessageNumber.ChannelData : SshMessageNumber.ChannelExtendedData;

        public void Write(SshWriter writer)
        {
            if (Type is { } type)
            {
                new ChannelExtendedDataMessage(Channel, type, Bytes).Write(writer);
            }
            else
            {
                new ChannelDataMessage(Channel, Bytes).Write(writer);
            }
        }
    }

    public static byte[] Encode(ISshMessage message)
    {
        using var writer = new SshWriter();
        message.Write(writer);
        return writer.ToArray();
    }
}
