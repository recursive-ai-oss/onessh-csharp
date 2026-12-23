using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using RecursiveAI.OneSsh.Terminal;
using static RecursiveAI.OneSsh.Tests.Terminal.TerminalHarness;

namespace RecursiveAI.OneSsh.Tests.Terminal;

public class CopyTests
{
    [Fact]
    public async Task CopiesBothWaysAndReturnsTheExit()
    {
        var backend = new FakeProcessBackend();
        await using ISshProcess started = await backend.StartAsync(new SshProcessRequest());
        FakeProcess process = backend.Started[0];
        var output = new MemoryStream();
        var error = new MemoryStream();
        Task<SshProcessExit> copy = started.CopyStreamsAsync(new MemoryStream("in"u8.ToArray()), output, error);
        Assert.Equal("in", await ReadToEndAsync(process.ReceivedInput));
        process.Output.Write("out"u8);
        process.ErrorOutput.Write("err"u8);
        process.Exit(new(4, null, false));
        Assert.Equal(4u, (await copy.WaitAsync(Patience)).ExitStatus);
        Assert.Equal("out", Encoding.UTF8.GetString(output.ToArray()));
        Assert.Equal("err", Encoding.UTF8.GetString(error.ToArray()));
    }

    [Fact]
    public async Task FailureWritingOutputEndsTheCopy()
    {
        var backend = new FakeProcessBackend();
        await using ISshProcess started = await backend.StartAsync(new SshProcessRequest());
        var closed = new MemoryStream();
        closed.Dispose();
        Task<SshProcessExit> copy = started.CopyStreamsAsync(Stream.Null, closed, new MemoryStream());
        backend.Started[0].Output.Write("out"u8);
        await Assert.ThrowsAnyAsync<Exception>(() => copy.WaitAsync(Patience));
    }

    [Fact]
    public void UnsafeAndNativeCodeStayInTheTerminalFolder()
    {
        string source = Path.GetFullPath(Path.Combine(Here(), "..", "..", "..", "..", "src"));
        Assert.SkipUnless(Directory.Exists(source), "the sources are not next to the tests");
        string terminal = Path.Combine(source, "OneSsh", "Terminal") + Path.DirectorySeparatorChar;
        var offenders = Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.StartsWith(terminal, StringComparison.Ordinal))
            .Where(f => File.ReadLines(f).Any(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal) && Regex.IsMatch(l, @"\b(unsafe|LibraryImport|DllImport|NativeMemory)\b")));
        Assert.Empty(offenders);

        static string Here([CallerFilePath] string path = "") => path;
    }
}
