using RecursiveAI.OneSsh.Client;

namespace OneSsh.Fuzz;

/// <summary>The <c>known_hosts</c> parser and matcher over a whole file. Nothing may be thrown.</summary>
internal static class KnownHostsTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        foreach (SshKnownHostEntry entry in SshKnownHosts.Parse("known_hosts", data))
        {
            entry.Matches("host.example", 22);
            entry.Matches("2001:db8::1", 2222);
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        const string key = "ssh-foo AAAAB3NzaC1mb28AAAAA";
        File.WriteAllText(
            Path.Combine(directory, "lines"),
            $"# c\n*.example,!a.example {key}\n[host.example]:2222 {key}\n@revoked * {key}\n@cert-authority h?st.* {key}\n"
            + $"|1|AAAAAAAAAAAAAAAAAAAAAAAAAAA=|AAAAAAAAAAAAAAAAAAAAAAAAAAA= {key}\n");
    }
}
