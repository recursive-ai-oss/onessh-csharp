using System.Diagnostics;
using RecursiveAI.OneSsh.Client.Forwarding;

namespace OneSsh.Fuzz;

/// <summary>The SOCKS handshake. However the bytes are cut up it must reach the same outcome, never ask for more than its bound
/// and throw nothing.</summary>
internal static class SocksTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (Drive(data, data.Length + 1) != Drive(data, 1))
        {
            throw new UnreachableException("The outcome depends on how the bytes arrived.");
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllBytes(Path.Combine(directory, "socks4a"), [4, 1, 0, 80, 0, 0, 0, 1, (byte)'u', 0, (byte)'h', 0]);
        File.WriteAllBytes(Path.Combine(directory, "socks5-name"), [5, 1, 0, 5, 1, 0, 3, 1, (byte)'h', 0, 80]);
        File.WriteAllBytes(Path.Combine(directory, "socks5-v6"), [5, 2, 2, 0, 5, 1, 0, 4, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187]);
    }

    private static (SocksStep Step, string? Host, int Port, int Used) Drive(ReadOnlySpan<byte> data, int chunk)
    {
        var socks = new SocksHandshake();
        int used = 0;
        int seen = Math.Min(chunk, data.Length);
        while (true)
        {
            SocksResult result = socks.Read(data[used..seen]);
            if (result.Step == SocksStep.NeedMore)
            {
                if (seen - used >= SocksHandshake.MaxMessageLength)
                {
                    throw new UnreachableException("A message longer than the bound.");
                }

                if (seen == data.Length)
                {
                    return (result.Step, null, 0, used);
                }

                seen = Math.Min(seen + chunk, data.Length);
                continue;
            }

            used += result.Consumed;
            if (result.Step != SocksStep.Reply)
            {
                return (result.Step, result.Host, result.Port, used);
            }
        }
    }
}
