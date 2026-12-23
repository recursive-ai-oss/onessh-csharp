using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RecursiveAI.OneSsh.Terminal.Unix;

/// <summary>A file descriptor read and written through <c>poll</c>.</summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed unsafe class UnixDescriptor : IPolledHandle
{
    private readonly bool _owned;
    private int _fd;

    public UnixDescriptor(int fd, bool owned = true)
    {
        _fd = fd;
        _owned = owned;
    }

    public int Fd => _fd;

    public int Read(Span<byte> buffer, int waitMilliseconds)
    {
        if (!Poll(Libc.POLLIN, waitMilliseconds))
        {
            return 0;
        }

        fixed (byte* pointer = buffer)
        {
            nint read = Libc.read(_fd, pointer, buffer.Length);
            if (read > 0)
            {
                return (int)read;
            }

            if (read < 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error == Libc.EAGAIN || error == Libc.EINTR)
                {
                    return 0;
                }

                // Linux reports a terminal nothing has open any more as an input/output error.
                if (error != Libc.EIO)
                {
                    throw Libc.Error("read", error);
                }
            }

            return -1;
        }
    }

    public int Write(ReadOnlySpan<byte> data, int waitMilliseconds)
    {
        if (!Poll(Libc.POLLOUT, waitMilliseconds))
        {
            return 0;
        }

        fixed (byte* pointer = data)
        {
            // A closed pipe gives EPIPE rather than a signal: the runtime ignores SIGPIPE in this process.
            nint written = Libc.write(_fd, pointer, data.Length);
            if (written >= 0)
            {
                return (int)written;
            }

            int error = Marshal.GetLastPInvokeError();
            return error == Libc.EAGAIN || error == Libc.EINTR ? 0 : -1;
        }
    }

    public void Dispose()
    {
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0 && _owned)
        {
            _ = Libc.close(fd);
        }
    }

    private bool Poll(short events, int waitMilliseconds)
    {
        var poll = new Libc.PollFd { Fd = _fd, Events = events };
        if (Libc.poll(&poll, 1, waitMilliseconds) <= 0)
        {
            return false;
        }

        // macOS cannot poll devices and says so with POLLNVAL. One of them is /dev/tty, where a read does block until something is
        // typed, so a reader must not be told there is input when there is none: select can watch devices there.
        return (poll.Returned & Libc.POLLNVAL) == 0 || !Libc.IsMac || Select(events, waitMilliseconds);
    }

    // Only for macOS. A descriptor past what a set holds, or one that select refuses, is reported ready, to fail where it is used.
    private bool Select(short events, int waitMilliseconds)
    {
        const int SetSize = 1024; // FD_SETSIZE
        if ((uint)_fd >= SetSize)
        {
            return true;
        }

        int* set = stackalloc int[SetSize / 32]; // Fixed bound: one bit for each descriptor a set can name.
        new Span<int>(set, SetSize / 32).Clear();
        set[_fd / 32] = 1 << (_fd % 32);
        var time = new Libc.TimeValue { Seconds = waitMilliseconds / 1000, Microseconds = waitMilliseconds % 1000 * 1000 };
        bool input = events == Libc.POLLIN;
        int ready = Libc.select(_fd + 1, input ? set : null, input ? null : set, null, &time);
        return ready > 0 || (ready < 0 && Marshal.GetLastPInvokeError() != Libc.EINTR);
    }
}
