using System.Security.Cryptography;

namespace RecursiveAI.OneSsh.Protocol;

/// <summary>A growable first-in, first-out byte buffer for the engine's input and output. It may hold plaintext, so memory is zeroed
/// when it is dropped.</summary>
internal sealed class ByteQueue : IDisposable
{
    private byte[] _buffer = [];
    private int _start;
    private int _end;

    public int Length => _end - _start;

    /// <summary>The size of the buffer behind the queue.</summary>
    internal int Capacity => _buffer.Length;

    public ReadOnlyMemory<byte> Written => _buffer.AsMemory(_start, Length);

    /// <summary>The unconsumed bytes, for processing in place.</summary>
    public Memory<byte> Unread => _buffer.AsMemory(_start, Length);

    /// <summary>Returns room for exactly <paramref name="count"/> more bytes, already counted as written.</summary>
    public Span<byte> Append(int count)
    {
        if (_end + count > _buffer.Length)
        {
            MakeRoom(count);
        }

        Span<byte> span = _buffer.AsSpan(_end, count);
        _end += count;
        return span;
    }

    public void Append(ReadOnlySpan<byte> data) => data.CopyTo(Append(data.Length));

    public void Consume(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, Length);
        _start += count;
        if (_start == _end)
        {
            _start = _end = 0;
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_buffer);
        _start = _end = 0;
    }

    private void MakeRoom(int count)
    {
        int length = Length;
        // Sliding the unread bytes to the front pays off only while they leave a good part of the buffer free. A backlog that nearly
        // fills it would otherwise be copied again for every few bytes appended.
        bool slide = length + count <= _buffer.Length && length <= _buffer.Length - (_buffer.Length / 4);
        byte[] target = slide ? _buffer : new byte[Math.Max(Math.Max(_buffer.Length * 2, length + count), 4096)];
        _buffer.AsSpan(_start, length).CopyTo(target);
        if (target != _buffer)
        {
            CryptographicOperations.ZeroMemory(_buffer);
            _buffer = target;
        }

        _start = 0;
        _end = length;
    }
}
