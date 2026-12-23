using System.Threading;
using System.IO.Pipelines;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Tests.Terminal;

/// <summary>A backend with no processes, for tests of what calls one: the test plays the process.</summary>
internal sealed class FakeProcessBackend : ISshProcessBackend
{
    public List<FakeProcess> Started { get; } = [];

    public ValueTask<ISshProcess> StartAsync(SshProcessRequest request, CancellationToken cancellationToken = default)
    {
        var process = new FakeProcess(request);
        Started.Add(process);
        return new(process);
    }
}

internal sealed class FakeProcess(SshProcessRequest request) : ISshProcess
{
    private readonly Pipe _input = new();
    private readonly Pipe _output = new();
    private readonly Pipe _error = new();
    private readonly TaskCompletionSource<SshProcessExit> _exit = new();

    public SshProcessRequest Request { get; } = request;

    public List<string> Signals { get; } = [];

    public List<SshTerminalSize> Sizes { get; } = [];

    public bool Disposed { get; private set; }

    public int Id => 1;

    public bool HasTerminal => Request.Terminal is not null;

    public Stream StandardInput => field ??= _input.Writer.AsStream();

    public Stream StandardOutput => field ??= _output.Reader.AsStream();

    public Stream StandardError => field ??= _error.Reader.AsStream();

    /// <summary>What was written to the process.</summary>
    public Stream ReceivedInput => field ??= _input.Reader.AsStream();

    public Stream Output => field ??= _output.Writer.AsStream();

    public Stream ErrorOutput => field ??= _error.Writer.AsStream();

    public void Exit(SshProcessExit exit)
    {
        _output.Writer.Complete();
        _error.Writer.Complete();
        _exit.SetResult(exit);
    }

    public bool Resize(SshTerminalSize size)
    {
        Sizes.Add(size);
        return HasTerminal;
    }

    public bool Signal(string name)
    {
        Signals.Add(name);
        return true;
    }

    public Task<SshProcessExit> WaitForExitAsync(CancellationToken cancellationToken = default) => _exit.Task.WaitAsync(cancellationToken);

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        return default;
    }
}
