using System.IO.Compression;

namespace RecursiveAI.OneSsh.Protocol.Transport;

/// <summary>One direction of <c>zlib</c> packet compression (RFC 4253 §6.2): one stream per set of keys, flushed after every
/// packet.</summary>
internal sealed class PacketCompressor : IDisposable
{
    private readonly MemoryStream _output = new();
    private readonly ZLibStream _zlib;

    public PacketCompressor() => _zlib = new ZLibStream(_output, CompressionLevel.Optimal, leaveOpen: true);

    /// <summary>The compressed payload, valid until the next call.</summary>
    public ReadOnlySpan<byte> Compress(ReadOnlySpan<byte> payload)
    {
        _output.SetLength(0);
        _zlib.Write(payload);
        _zlib.Flush();
        return _output.GetBuffer().AsSpan(0, (int)_output.Length);
    }

    public void Dispose()
    {
        _zlib.Dispose();
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_output.GetBuffer());
        _output.Dispose();
    }
}

/// <summary>The other direction. The output of one packet is bounded, so a small packet cannot expand without limit.</summary>
internal sealed class PacketDecompressor : IDisposable
{
    private readonly PacketInput _input = new();
    private readonly ZLibStream _zlib;
    private readonly int _limit;
    private byte[] _output = new byte[4096];
    private bool _awaitStream;

    /// <param name="limit">The largest decompressed payload.</param>
    /// <param name="awaitStream">Pass payloads through unchanged until one opens a zlib stream.</param>
    public PacketDecompressor(int limit, bool awaitStream = false)
    {
        _limit = limit;
        _awaitStream = awaitStream;
        _zlib = new ZLibStream(_input, CompressionMode.Decompress);
    }

    /// <summary>False when the data is not valid or expands past the limit. The result is valid until the next call.</summary>
    public bool TryDecompress(ReadOnlySpan<byte> compressed, out ReadOnlySpan<byte> payload)
    {
        payload = default;
        if (_awaitStream)
        {
            // RFC 1950 §2.2. No message a client may send has a number that reads as such a header.
            if (compressed.Length < 2 || (compressed[0] & 0x0F) != 8 || ((compressed[0] << 8) | compressed[1]) % 31 != 0)
            {
                payload = compressed;
                return true;
            }

            _awaitStream = false;
        }

        _input.Set(compressed);
        int length = 0;
        try
        {
            while (true)
            {
                if (length == _output.Length)
                {
                    if (length > _limit)
                    {
                        return false;
                    }

                    byte[] bigger = new byte[Math.Min(_output.Length * 2, _limit + 1)];
                    _output.CopyTo(bigger, 0);
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(_output);
                    _output = bigger;
                }

                int read = _zlib.Read(_output.AsSpan(length));
                if (read == 0)
                {
                    break;
                }

                length += read;
            }
        }
        catch (InvalidDataException)
        {
            return false;
        }

        if (length > _limit || !_input.IsDrained)
        {
            return false;
        }

        payload = _output.AsSpan(0, length);
        return true;
    }

    /// <summary>Zeroes the last packet's copies.</summary>
    public void Wipe()
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_output);
        _input.Wipe();
    }

    public void Dispose()
    {
        _zlib.Dispose();
        Wipe();
    }

    /// <summary>Hands the inflater one packet's bytes at a time.</summary>
    private sealed class PacketInput : Stream
    {
        private byte[] _data = [];
        private int _length;
        private int _position;

        public bool IsDrained => _position == _length;

        public void Wipe() => System.Security.Cryptography.CryptographicOperations.ZeroMemory(_data);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public void Set(ReadOnlySpan<byte> data)
        {
            if (data.Length > _data.Length)
            {
                _data = new byte[Math.Max(data.Length, 4096)];
            }

            data.CopyTo(_data);
            _length = data.Length;
            _position = 0;
        }

        public override int Read(Span<byte> buffer)
        {
            int count = Math.Min(buffer.Length, _length - _position);
            _data.AsSpan(_position, count).CopyTo(buffer);
            _position += count;
            return count;
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
