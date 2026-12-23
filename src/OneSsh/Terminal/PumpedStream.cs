using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;

namespace RecursiveAI.OneSsh.Terminal;

/// <summary>A native handle that is read or written with bounded waits, so the thread doing it can always be stopped.</summary>
internal interface IPolledHandle : IDisposable
{
    /// <summary>Bytes read, 0 when nothing arrived within the wait, or -1 at the end.</summary>
    int Read(Span<byte> buffer, int waitMilliseconds);

    /// <summary>Bytes written, 0 when there was no room within the wait, or -1 when the other end is gone.</summary>
    int Write(ReadOnlySpan<byte> data, int waitMilliseconds);
}

/// <summary>
/// Reads a native handle on its own thread into a bounded pipe. Terminal and pipe handles have no portable asynchronous I/O in the
/// base library, and a thread-pool read on them could neither be cancelled nor kept from exhausting the pool.
/// </summary>
internal sealed class ReadPump
{
    // Data ends a wait at once; its length only bounds how soon a stop is seen.
    private const int Wait = 100;
    private static readonly TimeSpan Quiet = TimeSpan.FromMilliseconds(200);
    private const long DrainLimit = 1024 * 1024;

    private readonly IPolledHandle _handle;
    private readonly Pipe _pipe;
    private readonly Thread _thread;
    private readonly TimeSpan _drainTimeout;
    private volatile bool _exited;
    private volatile bool _stop;

    public ReadPump(IPolledHandle handle, TimeSpan drainTimeout, int threshold = 64 * 1024)
    {
        _handle = handle;
        _drainTimeout = drainTimeout;
        _pipe = new Pipe(new PipeOptions(pauseWriterThreshold: threshold, resumeWriterThreshold: threshold / 2, useSynchronizationContext: false));
        Stream = _pipe.Reader.AsStream();
        _thread = new Thread(Run, 256 * 1024) { IsBackground = true, Name = "OneSsh terminal read" };
        _thread.Start();
    }

    public Stream Stream { get; }

    /// <summary>The process has exited: from now on the output ends by itself once quiet.</summary>
    public void ProcessExited() => _exited = true;

    /// <summary>Drops the output from now on, still reading it.</summary>
    public void Abandon()
    {
        _pipe.Reader.CancelPendingRead();
        _pipe.Reader.Complete();
    }

    /// <summary>Stops the thread and closes the handle. A read of the stream still waiting is cancelled.</summary>
    public void Stop()
    {
        _stop = true;
        Abandon();
        _thread.Join();
        _handle.Dispose();
    }

    private void Run()
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        PipeWriter writer = _pipe.Writer;
        bool discard = false;
        long drained = 0;
        TimeSpan quietFor = TimeSpan.Zero;
        TimeSpan active = TimeSpan.Zero;
        Exception? failure = null;
        try
        {
            while (!_stop)
            {
                bool exited = _exited;
                long started = Stopwatch.GetTimestamp();
                int read = _handle.Read(buffer, Wait);
                if (read < 0)
                {
                    break;
                }

                if (exited)
                {
                    // Time spent waiting for a slow consumer (below) does not count: what the process wrote must not be lost.
                    TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
                    active += elapsed;
                    quietFor = read == 0 ? quietFor + elapsed : TimeSpan.Zero;
                    drained += read;
                    if (quietFor >= Quiet || active >= _drainTimeout || drained > DrainLimit)
                    {
                        if (read > 0 && !discard)
                        {
                            writer.Write(buffer.AsSpan(0, read));
                        }

                        break;
                    }
                }

                if (read == 0 || discard)
                {
                    continue;
                }

                writer.Write(buffer.AsSpan(0, read));
                ValueTask<FlushResult> flush = writer.FlushAsync();
                FlushResult result = flush.IsCompleted ? flush.Result : flush.AsTask().GetAwaiter().GetResult();

                // Once the consumer is gone keep reading, so the other end is never left blocked on a full buffer.
                discard = result.IsCompleted;
            }
        }
        catch (Exception e)
        {
            failure = e;
        }
        finally
        {
            writer.Complete(failure);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}

/// <summary>Writes a bounded pipe to a native handle on its own thread.</summary>
internal sealed class WritePump
{
    private const int Wait = 20;

    private readonly IPolledHandle _handle;
    private readonly bool _closeAtEnd;
    private readonly Pipe _pipe;
    private readonly Thread _thread;
    private volatile bool _stop;

    /// <summary>With <paramref name="closeAtEnd"/>, disposing the stream closes the handle once everything is written.</summary>
    public WritePump(IPolledHandle handle, bool closeAtEnd)
    {
        _handle = handle;
        _closeAtEnd = closeAtEnd;
        _pipe = new Pipe(new PipeOptions(useSynchronizationContext: false));
        Stream = _pipe.Writer.AsStream();
        _thread = new Thread(Run, 256 * 1024) { IsBackground = true, Name = "OneSsh terminal write" };
        _thread.Start();
    }

    public Stream Stream { get; }

    /// <summary>Stops the thread, dropping what is not yet written.</summary>
    public void Stop()
    {
        _stop = true;
        _pipe.Reader.CancelPendingRead();
        _thread.Join();
        _handle.Dispose();
    }

    private void Run()
    {
        PipeReader reader = _pipe.Reader;
        try
        {
            while (!_stop)
            {
                ValueTask<ReadResult> pending = reader.ReadAsync();
                ReadResult result = pending.IsCompleted ? pending.Result : pending.AsTask().GetAwaiter().GetResult();
                foreach (ReadOnlyMemory<byte> segment in result.Buffer)
                {
                    ReadOnlySpan<byte> data = segment.Span;
                    while (!data.IsEmpty && !_stop)
                    {
                        int written = _handle.Write(data, Wait);
                        if (written < 0)
                        {
                            return;
                        }

                        data = data[written..];
                    }
                }

                reader.AdvanceTo(result.Buffer.End);
                if (result.IsCompleted)
                {
                    break;
                }
            }
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            // The process went away, or the stream was completed while being read.
        }
        finally
        {
            reader.Complete();
            if (_closeAtEnd)
            {
                _handle.Dispose();
            }
        }
    }
}
