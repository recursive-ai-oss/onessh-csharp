using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;

namespace RecursiveAI.OneSsh.Client;

/// <summary>A transport that runs a command and talks to the server through its standard input and output, as ssh_config(5)
/// <c>ProxyCommand</c> does.</summary>
[UnsupportedOSPlatform("browser")]
public static class SshProxyCommand
{
    /// <summary>For <see cref="SshClientSettings.OpenTransport"/>: each connection runs <paramref name="command"/> with the
    /// user's shell (<c>SHELL</c>, else <c>/bin/sh</c>, as <c>exec command</c>; <c>cmd.exe</c> on Windows). Its standard error is
    /// this process's. Closing the connection kills the command and the processes it started.</summary>
    /// <param name="command">The command line, passed to the shell as it is. No token is expanded and nothing is quoted: never
    /// build it from a name that came from somewhere untrusted.</param>
    /// <returns>The opener. It throws <see cref="IOException"/> when the shell cannot be started and
    /// <see cref="PlatformNotSupportedException"/> on a platform without processes.</returns>
    public static Func<CancellationToken, ValueTask<Stream>> Transport(string command)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(command);
        return Transport(command, Environment.GetEnvironmentVariable("SHELL"));
    }

    internal static Func<CancellationToken, ValueTask<Stream>> Transport(string command, string? shell) => cancellationToken =>
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (OperatingSystem.IsBrowser() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS())
        {
            throw new PlatformNotSupportedException("This platform cannot run a proxy command.");
        }

        var start = new ProcessStartInfo
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        if (OperatingSystem.IsWindows())
        {
            // cmd.exe has its own quoting: with /s it strips the outer quotes and keeps the rest as written.
            start.FileName = "cmd.exe";
            start.Arguments = $"/d /s /c \"{command}\"";
        }
        else
        {
            start.FileName = string.IsNullOrEmpty(shell) ? "/bin/sh" : shell;
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add("exec " + command);
        }

        try
        {
            return ValueTask.FromResult<Stream>(new ProcessStream(Process.Start(start)!));
        }
        catch (Win32Exception ex)
        {
            throw new IOException($"The shell {start.FileName} for the proxy command cannot be started.", ex);
        }
    };

    // The command's standard output and input as one stream.
    private sealed class ProcessStream(Process process) : Stream
    {
        private readonly Stream _output = process.StandardOutput.BaseStream;
        private readonly Stream _input = process.StandardInput.BaseStream;
        private int _disposed;

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _output.ReadAsync(buffer, cancellationToken);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _output.ReadAsync(buffer, offset, count, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => _output.Read(buffer, offset, count);

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _input.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            await _input.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count)
        {
            _input.Write(buffer, offset, count);
            _input.Flush();
        }

        public override void Flush() => _input.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _input.FlushAsync(cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try
                {
                    // Before the pipes close, so that the children can still be found through their parent.
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or AggregateException)
                {
                    // It ended by itself, or is not ours to end.
                }

                try
                {
                    _input.Dispose();
                }
                catch (IOException)
                {
                }

                _output.Dispose();
                process.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
