using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Protocol;

// The connection layer's part of the engine.
public sealed partial class SshEngine
{
    /// <summary>Opens a channel and returns its local number; <see cref="ChannelOpened"/> or <see cref="ChannelOpenFailed"/> follows.
    /// Numbers are not reused until the counter wraps.</summary>
    /// <exception cref="SshChannelOpenException">The connection has <see cref="SshLimits.MaxChannels"/> channels.</exception>
    /// <exception cref="InvalidOperationException">The connection is not authenticated, or is closed.</exception>
    public uint OpenChannel(ChannelOpenData data) => AcceptsChannelCommands()
        ? _connection.OpenChannel(data)
        : throw new InvalidOperationException("The connection is closed.");

    /// <summary>Accepts the channel of <see cref="ChannelOpenRequested"/>.</summary>
    public void AcceptChannel(uint channel)
    {
        if (AcceptsChannelCommands())
        {
            _connection.AcceptChannel(channel);
        }
    }

    /// <summary>Refuses the channel of <see cref="ChannelOpenRequested"/>.</summary>
    public void RejectChannel(uint channel, SshChannelOpenFailureReason reason, string description = "")
    {
        if (AcceptsChannelCommands())
        {
            _connection.RejectChannel(channel, reason, description);
        }
    }

    /// <summary>Sends a channel request. Replies arrive in request order; a channel that closes first answers none of them. On a
    /// channel already closed this does nothing.</summary>
    /// <exception cref="InvalidOperationException"><see cref="SshLimits.MaxPendingRequests"/> requests on the channel await a
    /// reply, or the channel is not open yet.</exception>
    public void SendChannelRequest(uint channel, ChannelRequest request, bool wantReply)
    {
        if (AcceptsChannelCommands())
        {
            _connection.SendRequest(channel, request, wantReply);
        }
    }

    /// <summary>Answers the oldest unanswered <see cref="ChannelRequestReceived"/> of the channel that wanted a reply.
    /// Refusing a shell or command also closes the channel (<see cref="ChannelClosed"/> follows); refusing a subsystem leaves it
    /// open.</summary>
    public void ReplyToChannelRequest(uint channel, bool success)
    {
        if (AcceptsChannelCommands())
        {
            _connection.ReplyToRequest(channel, success);
        }
    }

    /// <summary>Sends as much of <paramref name="data"/> as the peer's window and the output buffer
    /// (<see cref="SshLimits.MaxBufferedBytes"/>) allow and returns how many bytes that was, possibly zero; wait for
    /// <see cref="ChannelWindowAvailable"/>, or flush <see cref="Output"/> or wait for <see cref="KeyExchangeCompleted"/>, and try
    /// again. <paramref name="extendedDataType"/> is null for ordinary data.</summary>
    /// <exception cref="InvalidOperationException">The channel or connection is closed, even if the event saying so has not been
    /// read yet; end of file was already sent; or the channel is not open yet.</exception>
    public int SendData(uint channel, ReadOnlySpan<byte> data, uint? extendedDataType = null) =>
        AcceptsChannelCommands()
        ? _connection.SendData(channel, data, extendedDataType)
        : throw new InvalidOperationException("The connection is closed.");

    /// <summary>Says <paramref name="count"/> received bytes were handled, so the window may grow again. Standard output and
    /// standard error share one window, and bytes may be credited in any order, but only after their event was read. Bytes of a
    /// channel the peer closed stay counted against <see cref="SshLimits.MaxBufferedBytes"/> until consumed or until
    /// <see cref="CloseChannel"/>.</summary>
    /// <exception cref="InvalidOperationException">More than the channel has received and not consumed.</exception>
    public void ConsumeData(uint channel, int count)
    {
        if (AcceptsChannelCommands())
        {
            _connection.ConsumeData(channel, count);
        }
    }

    /// <summary>Sends end of file: no more data will be sent on the channel.</summary>
    public void SendEof(uint channel)
    {
        if (AcceptsChannelCommands())
        {
            _connection.SendEof(channel);
        }
    }

    /// <summary>Closes the channel; <see cref="ChannelClosed"/> follows when the peer has closed too. Call it also on a channel the
    /// peer closed, to drop data that will not be read.</summary>
    public void CloseChannel(uint channel)
    {
        if (AcceptsChannelCommands())
        {
            _connection.CloseChannel(channel);
        }
    }

    /// <summary>Sends a global request. Replies arrive in request order.</summary>
    /// <exception cref="InvalidOperationException"><see cref="SshLimits.MaxPendingRequests"/> requests await a reply.</exception>
    public void SendGlobalRequest(GlobalRequest request, bool wantReply)
    {
        if (AcceptsChannelCommands())
        {
            _connection.SendGlobalRequest(request, wantReply);
        }
    }

    /// <summary>Answers the oldest unanswered <see cref="GlobalRequestReceived"/> that wanted a reply. Every such event must be
    /// answered, or later replies wait behind it. A successful <c>tcpip-forward</c> on port 0 carries the port chosen.</summary>
    public void ReplyToGlobalRequest(bool success, ReadOnlySpan<byte> responseData = default)
    {
        if (AcceptsChannelCommands())
        {
            _connection.ReplyToGlobalRequest(success, responseData);
        }
    }

    // Output not yet written. The transport also counts what it holds back during a key exchange.
    int ILayerHost.PendingOutputBytes => _transport.PendingOutputBytes;

    void ILayerHost.SendKeepAlive() => _connection.SendKeepAlive();

    // A command that races the end of the connection does nothing; one before authentication is a caller's error.
    private bool AcceptsChannelCommands() => Phase switch
    {
        SshEnginePhase.Connection => true,
        SshEnginePhase.Closed => false,
        _ => throw new InvalidOperationException("Channels exist only after authentication."),
    };
}
