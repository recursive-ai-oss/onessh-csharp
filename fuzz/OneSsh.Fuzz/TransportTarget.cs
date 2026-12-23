using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Transport;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Fuzz;

/// <summary>The transport's reading of a peer: identification, packets and the key exchange messages. Byte 0 picks the role and
/// whether an identification string is supplied; the rest is what the peer sends, in pieces whose sizes it chooses. Nothing may
/// escape the transport, nothing reaches the layers above without a key exchange, and the output stays bounded.</summary>
internal static class TransportTarget
{
    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);

        // A server hearing a KEXINIT-sized packet, and a client hearing a banner and then nonsense.
        File.WriteAllBytes(Path.Combine(directory, "server"), [0, 3, 0, 0, 0, 12, 10, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        File.WriteAllBytes(Path.Combine(directory, "client"), [3, 4, .. "SSH-2.0-x\r\n"u8, 2, 0, 0, 0, 0, 0, 0, 0]);
    }

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        SshRole role = (data[0] & 1) == 0 ? SshRole.Server : SshRole.Client;
        var host = new Host(role);
        var limits = new SshLimits { MaxPacketLength = 35000, MaxBufferedBytes = 65536 };
        SshEngineOptions options = role == SshRole.Server
            ? new SshServerEngineOptions { HostKeys = [], AuthenticationMethods = ["none"], Algorithms = SshAlgorithms.Default(role), Limits = limits }
            : new SshClientEngineOptions { UserName = "fuzz", Algorithms = SshAlgorithms.Default(role), Limits = limits };
        using var transport = new TransportLayer(host, options);
        host.Transport = transport;
        transport.Start();
        if ((data[0] & 2) == 0)
        {
            transport.ReceiveBytes("SSH-2.0-fuzz\r\n"u8);
        }

        ReadOnlySpan<byte> rest = data[1..];
        while (!rest.IsEmpty && !host.IsClosed)
        {
            int size = Math.Min(rest.Length - 1, rest[0] * 4);
            transport.ReceiveBytes(rest.Slice(1, size));
            rest = rest[(1 + size)..];
        }

        transport.ReceiveEndOfStream();
        if (transport.PendingOutputBytes > 512 * 1024)
        {
            throw new InvalidOperationException("the output grew without bound");
        }
    }

    private sealed class Host(SshRole role) : ITransportHost
    {
        public TransportLayer? Transport { get; set; }

        public SshRole Role => role;

        public SshLimits Limits { get; } = new() { MaxPacketLength = 35000, MaxBufferedBytes = 65536 };

        public TimeSpan Now => TimeSpan.Zero;

        public bool IsClosed { get; private set; }

        public bool IsInputPaused { get; private set; }

        public bool IsEventQueueFull => false;

        public ReadOnlyMemory<byte> SessionId => Transport!.SessionId;

        public ReadOnlyMemory<byte> ServerHostKey => Transport!.ServerHostKey;

        public string PeerIdentification => Transport!.PeerIdentification;

        public IReadOnlyList<string> ServerSignatureAlgorithms => Transport!.ServerSignatureAlgorithms;

        public int PendingOutputBytes => Transport!.PendingOutputBytes;

        public void Send(ISshMessage message) => Transport!.SendPayload(message.ToPayload());

        public void SendPayload(ReadOnlySpan<byte> payload) => Transport!.SendPayload(payload);

        public void Raise(SshEvent sshEvent)
        {
        }

        public void Processed(int payloadLength)
        {
        }

        public void PauseInput() => IsInputPaused = true;

        public void ResumeInput() => IsInputPaused = false;

        public void Close(SshException error, SshDisconnectReason reason, string description)
        {
            if (!IsClosed)
            {
                Transport!.SendDisconnect(reason, description);
                IsClosed = true;
            }
        }

        public void PeerClosed(SshException error) => IsClosed = true;

        public void CompleteAuthentication(string userName, SshSessionPolicy? policy)
        {
        }

        public void BeginKeyExchange()
        {
        }

        public void BeginAuthentication() => throw new InvalidOperationException("keys were agreed with a peer that cannot sign");

        public bool Dispatch(ReadOnlySpan<byte> payload) =>
            throw new SshProtocolException(SshDisconnectReason.ProtocolError, "nothing may arrive here before the first key exchange");
    }
}
