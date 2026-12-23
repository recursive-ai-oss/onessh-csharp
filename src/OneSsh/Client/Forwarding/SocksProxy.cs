namespace RecursiveAI.OneSsh.Client.Forwarding;

/// <summary>The I/O of a SOCKS request, for a client on a local socket or at the far end of a channel.</summary>
internal static class SocksProxy
{
    /// <summary>Reads up to the CONNECT request. Null when the client left or was refused: its connection is then to be closed.
    /// <paramref name="buffer"/> holds, from its start, the <c>Early</c> bytes that followed the request.</summary>
    /// <param name="socks">The handshake.</param>
    /// <param name="buffer">At least <see cref="SocksHandshake.MaxMessageLength"/> bytes.</param>
    /// <param name="read">Reads from the client.</param>
    /// <param name="send">Writes all of a reply to the client.</param>
    /// <param name="cancellationToken">Also the deadline: the whole request has that long, however it is cut up.</param>
    public static async Task<(SocksResult Request, int Early)?> ReadRequestAsync(
        SocksHandshake socks, byte[] buffer, Func<Memory<byte>, CancellationToken, ValueTask<int>> read,
        Func<byte[], CancellationToken, ValueTask> send, CancellationToken cancellationToken)
    {
        int filled = 0;
        while (true)
        {
            SocksResult result = socks.Read(buffer.AsSpan(0, filled));
            if (result.Step == SocksStep.NeedMore)
            {
                int count = filled < buffer.Length ? await read(buffer.AsMemory(filled), cancellationToken).ConfigureAwait(false) : 0;
                if (count == 0)
                {
                    return null;
                }

                filled += count;
                continue;
            }

            buffer.AsSpan(result.Consumed, filled - result.Consumed).CopyTo(buffer);
            filled -= result.Consumed;
            if (result.Step == SocksStep.Connect)
            {
                return (result, filled);
            }

            await send(result.Reply!, cancellationToken).ConfigureAwait(false);
            if (result.Step == SocksStep.Refuse)
            {
                return null;
            }
        }
    }
}
