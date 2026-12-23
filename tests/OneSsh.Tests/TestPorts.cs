global using TestPorts = RecursiveAI.OneSsh.Tests.TestPorts;

using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Ports for what cannot be asked for port 0: another program's listener, or a destination where nothing listens. They are
/// taken below the range the system picks from for port 0 and for outgoing connections, so that neither takes one between here and
/// its use, and none is handed out twice.</summary>
internal static class TestPorts
{
    private const int First = 20000;
    private const int Count = 12000;

    private static int _next = Random.Shared.Next(Count);

    public static int Free()
    {
        while (true)
        {
            int port = First + (int)((uint)Interlocked.Increment(ref _next) % Count);
            if (IsFree(IPAddress.Loopback, port) && (!Socket.OSSupportsIPv6 || IsFree(IPAddress.IPv6Loopback, port)))
            {
                return port;
            }
        }
    }

    private static bool IsFree(IPAddress address, int port)
    {
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.Bind(new IPEndPoint(address, port));
            socket.Listen();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}
