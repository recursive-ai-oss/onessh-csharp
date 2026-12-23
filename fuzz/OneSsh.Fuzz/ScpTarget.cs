using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Scp;

namespace OneSsh.Fuzz;

/// <summary>The scp reader under the download side, over whatever a server might send. Only <see cref="SshScpException"/> may be
/// thrown, and no name that reaches the target may lead out of its directory.</summary>
internal static class ScpTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        var options = new ScpOptions { Recursive = true, MaxBytes = 1 << 20, MaxEntries = 64, MaxDepth = 8 };
        using var target = new CheckingTarget();
        try
        {
            var reader = new ScpReader(new MemoryStream(data.ToArray()));
            ScpSink.ReceiveAsync(reader, new ScpWriter(Stream.Null), "want", target, options, default).GetAwaiter().GetResult();
        }
        catch (SshScpException)
        {
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "file"), "T1 0 2 0\nC0644 3 want\nabc\0");
        File.WriteAllText(Path.Combine(directory, "tree"), "D0755 0 want\nC0600 0 a\n\0D0700 0 b\nE\nE\n");
        File.WriteAllText(Path.Combine(directory, "error"), "D0755 0 want\n\u0001scp: x: Permission denied\nE\n");
    }

    private sealed class CheckingTarget : IScpTarget
    {
        private static void Check(string name)
        {
            if (name is "" or "." or ".." || name.AsSpan().IndexOfAny('/', '\\', '\0') >= 0)
            {
                throw new InvalidOperationException("A name that leads out was accepted.");
            }
        }

        public void BeginDirectory(string name, int mode, ScpTimesRecord? times) => Check(name);

        public void EndDirectory()
        {
        }

        public Stream BeginFile(string name, int mode, ScpTimesRecord? times)
        {
            Check(name);
            return Stream.Null;
        }

        public Task EndFileAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public void Commit()
        {
        }

        public void Dispose()
        {
        }
    }
}
