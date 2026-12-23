using System.Text;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Fuzz;

/// <summary>The <c>authorized_keys</c> line parser over a whole file. Nothing may be thrown, and narrowing a policy that grants
/// nothing by any line must still grant nothing.</summary>
internal static class AuthorizedKeysTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        foreach (ReadOnlySpan<char> line in Encoding.UTF8.GetString(data).AsSpan().EnumerateLines())
        {
            if (AuthorizedKey.TryParse(line.ToString(), TimeZoneInfo.Utc) is not { } entry)
            {
                continue;
            }

            SshSessionPolicy narrowed = SshSessionPolicy.None.Restrict(entry.Restriction);
            if (narrowed.AllowExec || narrowed.AllowShell || narrowed.AllowPty || narrowed.AllowAgentForwarding
                || !narrowed.LocalForwarding.IsEmpty || !narrowed.RemoteForwarding.IsEmpty || !narrowed.Environment.IsEmpty)
            {
                throw new InvalidOperationException("An authorized_keys line widened a policy that grants nothing.");
            }

            entry.From?.Matches(System.Net.IPAddress.Loopback);
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        const string key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        File.WriteAllText(
            Path.Combine(directory, "lines"),
            $"# c\n{key} c\nrestrict,pty,command=\"a \\\"b\\\"\",from=\"!10.0.0.1,10.0.0.0/8\" {key}\n"
            + $"cert-authority,principals=\"a,b\",expiry-time=\"20990101Z\",environment=\"A=1\",permitopen=\"[::1]:*\",permitlisten=\"8080\" {key}\n");
    }
}
