using System.Net.Sockets;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>Cuts a forwarded connection off.</summary>
internal static class SocketAbort
{
    // On Apple systems a peer that is reading while the reset arrives can miss it and then wait for ever (seen with plain sockets on
    // loopback), so there the connection is shut down and closed, and the peer sees an ordinary end.
    private static readonly bool ResetCanBeMissed =
        OperatingSystem.IsMacOS() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS() || OperatingSystem.IsMacCatalyst();

    /// <summary>Closes the socket. A TCP peer gets a reset, so that it does not take a cut-off stream for a complete one; on Apple
    /// systems, and for a Unix socket, it sees the end of the stream.</summary>
    public static void Abort(Socket socket)
    {
        try
        {
            if (ResetCanBeMissed)
            {
                socket.Shutdown(SocketShutdown.Both);
            }
            else if (socket.AddressFamily != AddressFamily.Unix)
            {
                socket.LingerState = new LingerOption(true, 0);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // Never connected, or already gone.
        }

        socket.Dispose();
    }
}
