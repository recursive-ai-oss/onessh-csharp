namespace RecursiveAI.OneSsh;

/// <summary>The limits of one connection. Every layer takes its bounds from here; they are all on by default.</summary>
public sealed record SshLimits
{
    /// <summary>The defaults.</summary>
    public static SshLimits Default { get; } = new();

    /// <summary>The largest packet_length accepted, in bytes. Default 256 KiB; never below the 35000 bytes of RFC 4253 §6.1, and
    /// never more than one byte short of 1 GiB.</summary>
    public int MaxPacketLength { get; init; } = 256 * 1024;

    /// <summary>The receive window of each channel, in bytes. Default 2 MiB.</summary>
    public int ChannelWindowSize { get; init; } = 2 * 1024 * 1024;

    /// <summary>The largest channel data payload accepted, in bytes. Default 32 KiB.</summary>
    public int ChannelMaxPacketSize { get; init; } = 32 * 1024;

    /// <summary>The most channels open at once. Default 64.</summary>
    public int MaxChannels { get; init; } = 64;

    /// <summary>The most bytes one connection buffers in either direction before it stops accepting more. Default 16 MiB. Whatever
    /// is set, queued output never passes 1 GiB, of which channel data takes at most 512 MiB.</summary>
    public int MaxBufferedBytes { get; init; } = 16 * 1024 * 1024;

    /// <summary>The most global or channel requests awaiting a reply. Default 64.</summary>
    public int MaxPendingRequests { get; init; } = 64;

    /// <summary>The most lines a server may send before its identification string. Default 1024, each at most 8192 bytes.</summary>
    public int MaxPreambleLines { get; init; } = 1024;

    /// <summary>Server: failed authentication attempts before disconnecting. Default 6, as <c>MaxAuthTries</c> in sshd_config(5).</summary>
    public int MaxAuthenticationAttempts { get; init; } = 6;

    /// <summary>Server: how long a connection may take to authenticate. Default 120 seconds, as <c>LoginGraceTime</c>.
    /// Client: how long the server may take to complete authentication.</summary>
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>Bytes sent or received under one set of keys before a new key exchange. Null (default) uses the cipher's bound:
    /// 1 GiB for 128-bit block ciphers and AEADs, 64 MiB for 64-bit block ciphers (RFC 4344 §3.2).</summary>
    public long? RekeyAfterBytes { get; init; }

    /// <summary>Time under one set of keys before a new key exchange. Default one hour (RFC 4253 §9). Zero turns it off.</summary>
    public TimeSpan RekeyInterval { get; init; } = TimeSpan.FromHours(1);

    /// <summary>How long a rekey may take before the connection is closed. Default two minutes. Zero turns it off. The first key
    /// exchange is covered by <see cref="AuthenticationTimeout"/>.</summary>
    public TimeSpan KeyExchangeTimeout { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>How long the peer may be silent before a keepalive is sent. Default zero: off.</summary>
    public TimeSpan KeepAliveInterval { get; init; }

    /// <summary>Unanswered keepalives before the connection is declared lost. Default 3.</summary>
    public int KeepAliveCountMax { get; init; } = 3;
}
