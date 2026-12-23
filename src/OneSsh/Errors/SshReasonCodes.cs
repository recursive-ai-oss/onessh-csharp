namespace RecursiveAI.OneSsh;

/// <summary>Why a connection was closed: the reason codes of <c>SSH_MSG_DISCONNECT</c> (RFC 4253 §11.1).</summary>
public enum SshDisconnectReason : uint
{
    /// <summary>No reason given (not sent on the wire by this library).</summary>
    None = 0,

    /// <summary>The host is not allowed to connect.</summary>
    HostNotAllowedToConnect = 1,

    /// <summary>The peer broke the protocol.</summary>
    ProtocolError = 2,

    /// <summary>Key exchange failed, including a failed negotiation.</summary>
    KeyExchangeFailed = 3,

    /// <summary>Reserved by RFC 4253.</summary>
    Reserved = 4,

    /// <summary>A packet failed its integrity check.</summary>
    MacError = 5,

    /// <summary>Compression failed.</summary>
    CompressionError = 6,

    /// <summary>The requested service is not available.</summary>
    ServiceNotAvailable = 7,

    /// <summary>The protocol version is not supported.</summary>
    ProtocolVersionNotSupported = 8,

    /// <summary>The host key could not be verified.</summary>
    HostKeyNotVerifiable = 9,

    /// <summary>The connection was lost.</summary>
    ConnectionLost = 10,

    /// <summary>The application closed the connection.</summary>
    ByApplication = 11,

    /// <summary>Too many connections.</summary>
    TooManyConnections = 12,

    /// <summary>The user cancelled authentication.</summary>
    AuthCancelledByUser = 13,

    /// <summary>No authentication method is left to try.</summary>
    NoMoreAuthMethodsAvailable = 14,

    /// <summary>The user name is not acceptable.</summary>
    IllegalUserName = 15,
}

/// <summary>Why a channel could not be opened: the reason codes of <c>SSH_MSG_CHANNEL_OPEN_FAILURE</c> (RFC 4254 §5.1).</summary>
public enum SshChannelOpenFailureReason : uint
{
    /// <summary>No reason given.</summary>
    None = 0,

    /// <summary>Refused by policy.</summary>
    AdministrativelyProhibited = 1,

    /// <summary>The connection the channel was for could not be made.</summary>
    ConnectFailed = 2,

    /// <summary>The channel type is not known.</summary>
    UnknownChannelType = 3,

    /// <summary>A resource limit was reached.</summary>
    ResourceShortage = 4,
}
