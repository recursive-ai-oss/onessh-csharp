using System.Buffers.Binary;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary><c>session-bind@openssh.com</c> (<c>PROTOCOL.agent</c>): tells an agent which server one of its connections is for,
/// so that it can hold keys added with <c>ssh-add -h</c> to the hosts they allow.</summary>
internal static class AgentBinding
{
    private const byte Extension = 27;

    /// <summary>The request for the current connection, framed. <paramref name="forwarding"/> is false when the connection is
    /// used to log in and true when the server is lent the agent.</summary>
    public static byte[] Message(IProtocolEngine engine, bool forwarding)
    {
        using var message = new SshWriter();
        message.WriteByte(Extension);
        message.WriteString("session-bind@openssh.com");
        message.WriteString(engine.ServerHostKey.Span);
        message.WriteString(engine.SessionId.Span);
        message.WriteString(engine.HostKeySignature.Span);
        message.WriteByte(forwarding ? (byte)1 : (byte)0);
        using var frame = new SshWriter();
        frame.WriteString(message.Written);
        return frame.Written.ToArray();
    }

    /// <summary>Sends the request on an agent connection, before anything else. An agent that does not know it answers that it
    /// failed, and restricts no keys: it is used all the same, as ssh does.</summary>
    public static async Task SendAsync(Stream agent, byte[] binding, CancellationToken cancellationToken)
    {
        await agent.WriteAsync(binding, cancellationToken).ConfigureAwait(false);
        byte[] header = new byte[4];
        await agent.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is 0 or > 1024)
        {
            throw new IOException("The agent's answer to session-bind is malformed.");
        }

        await agent.ReadExactlyAsync(new byte[length], cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>A private socket that leads to an agent and binds each connection first. OneCrypto's agent client, which speaks the
/// rest of the protocol, takes only a socket path and has no call for the binding.</summary>
[UnsupportedOSPlatform("browser")]
internal sealed class BoundAgentSocket : IAsyncDisposable
{
    // The shortest limit on a socket address among the platforms is 104 bytes.
    private const int LongestPath = 100;

    private readonly string _agent;
    private readonly byte[] _binding;
    private readonly string _directory;
    private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    private readonly CancellationTokenSource _stop = new();
    private Task _serving = Task.CompletedTask;

    private BoundAgentSocket(string agent, byte[] binding, string directory)
    {
        _agent = agent;
        _binding = binding;
        _directory = directory;
    }

    public string Path => System.IO.Path.Combine(_directory, "a");

    /// <exception cref="IOException">No private socket could be made: the agent is not to be used without the binding.</exception>
    public static BoundAgentSocket Start(string agent, byte[] binding)
    {
        BoundAgentSocket? socket = null;
        try
        {
            socket = new BoundAgentSocket(agent, binding, PrivateDirectory());
            socket._listener.Bind(new UnixDomainSocketEndPoint(socket.Path));
            socket._listener.Listen();
            socket._serving = socket.ServeAsync();
            return socket;
        }
        catch (Exception ex) when (ex is SocketException or UnauthorizedAccessException or ArgumentException or IOException)
        {
            socket?.Remove();
            throw new IOException($"No socket could be made to bind the ssh-agent to the server: {ex.Message}", ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        await _serving.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Remove();
    }

    // Only this user may enter it.
    private static string PrivateDirectory()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ssh-");
        if (OperatingSystem.IsWindows() || System.Text.Encoding.UTF8.GetByteCount(directory.FullName) + 2 <= LongestPath)
        {
            return directory.FullName;
        }

        directory.Delete();
        return Directory.CreateDirectory(
            "/tmp/ssh-" + RandomNumberGenerator.GetHexString(16, lowercase: true),
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute).FullName;
    }

    private void Remove()
    {
        _listener.Dispose();
        _stop.Dispose();
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An empty directory left behind harms nothing.
        }
    }

    // One connection at a time, which is how the client uses it.
    private async Task ServeAsync()
    {
        while (true)
        {
            using Socket client = await _listener.AcceptAsync(_stop.Token).ConfigureAwait(false);
            try
            {
                using var upstream = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await upstream.ConnectAsync(new UnixDomainSocketEndPoint(_agent), _stop.Token).ConfigureAwait(false);
                await using var agent = new NetworkStream(upstream);
                await using var local = new NetworkStream(client);
                await AgentBinding.SendAsync(agent, _binding, _stop.Token).ConfigureAwait(false);
                using var done = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                Task requests = local.CopyToAsync(agent, done.Token);
                Task replies = agent.CopyToAsync(local, done.Token);
                await Task.WhenAny(requests, replies).ConfigureAwait(false);
                await done.CancelAsync().ConfigureAwait(false);
                await Task.WhenAll(requests, replies).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
            catch (Exception ex) when (ex is SocketException or IOException)
            {
                // The closed connection tells the client.
            }
        }
    }
}
