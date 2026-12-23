namespace RecursiveAI.OneSsh.Scp;

/// <summary>Reads the peer's side of an scp conversation from a stream. It holds one buffer and never more than one line of the
/// peer's text, and does nothing but read; what to do with a record is the caller's business.</summary>
internal sealed class ScpReader(Stream stream)
{
    private readonly byte[] _buffer = new byte[32 * 1024];
    private int _start;
    private int _end;

    /// <summary>The next record, or null when the stream ends between records.</summary>
    /// <exception cref="SshScpException">The data is not a record, or the stream ends inside one.</exception>
    public async ValueTask<ScpRecord?> ReadRecordAsync(CancellationToken cancellationToken)
    {
        if (!await FillAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return Parse((await ReadLineAsync(cancellationToken).ConfigureAwait(false)).Span);
    }

    /// <summary>The answer to something sent: null for success, else the error.</summary>
    /// <exception cref="SshScpException">The stream ended, or the byte is not a status.</exception>
    public async ValueTask<ScpErrorRecord?> ReadStatusAsync(CancellationToken cancellationToken)
    {
        if (!await FillAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new SshScpException("The server ended the transfer before answering.");
        }

        byte status = _buffer[_start];
        if (status == 0)
        {
            _start++;
            return null;
        }

        ReadOnlyMemory<byte> line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
        return status is 1 or 2
            ? new ScpErrorRecord(status == 2, ScpText.Printable(line.Span[1..]))
            : throw new SshScpException($"The server sent \"{ScpText.Printable(line.Span)}\" where an answer was due. A shell start-up file that prints something causes this.");
    }

    /// <summary>The error the peer sent before it ended the transfer, past any successes not yet read; null when the next thing
    /// is something else or there is nothing whole to read. Only for a transfer that has already failed.</summary>
    public async ValueTask<ScpErrorRecord?> ReadPendingErrorAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (await FillAsync(cancellationToken).ConfigureAwait(false))
            {
                byte status = _buffer[_start];
                if (status == 0)
                {
                    _start++;
                    continue;
                }

                if (status is not (1 or 2))
                {
                    break;
                }

                ReadOnlyMemory<byte> line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
                return new ScpErrorRecord(status == 2, ScpText.Printable(line.Span[1..]));
            }
        }
        catch (Exception e) when (e is SshException or IOException or OperationCanceledException)
        {
            // The failure already in hand is the one to report.
        }

        return null;
    }

    /// <summary>Data of a file: at least one byte.</summary>
    /// <exception cref="SshScpException">The stream ended.</exception>
    public async ValueTask<int> ReadContentAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (!await FillAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new SshScpException("The server ended the transfer inside a file.");
        }

        int count = Math.Min(destination.Length, _end - _start);
        _buffer.AsMemory(_start, count).CopyTo(destination);
        _start += count;
        return count;
    }

    private async ValueTask<bool> FillAsync(CancellationToken cancellationToken)
    {
        if (_start < _end)
        {
            return true;
        }

        _start = 0;
        _end = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
        return _end > 0;
    }

    /// <summary>Up to the next line feed, which is consumed and left out. Valid until the next read.</summary>
    private async ValueTask<ReadOnlyMemory<byte>> ReadLineAsync(CancellationToken cancellationToken)
    {
        int searched = 0;
        while (true)
        {
            int length = _buffer.AsSpan(_start + searched, _end - _start - searched).IndexOf((byte)'\n');
            if (length >= 0)
            {
                length += searched;
            }

            if (length > ScpText.MaxLineBytes || (length < 0 && _end - _start > ScpText.MaxLineBytes))
            {
                throw new SshScpException("The server sent a line that is too long.");
            }

            if (length >= 0)
            {
                ReadOnlyMemory<byte> line = _buffer.AsMemory(_start, length);
                _start += length + 1;
                return line;
            }

            searched = _end - _start;
            if (_start > 0)
            {
                _buffer.AsSpan(_start, searched).CopyTo(_buffer);
                _start = 0;
                _end = searched;
            }

            int read = await stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new SshScpException($"The server ended the transfer inside a line: \"{ScpText.Printable(_buffer.AsSpan(0, _end))}\".");
            }

            _end += read;
        }
    }

    internal static ScpRecord Parse(ReadOnlySpan<byte> line)
    {
        if (line.Length > 0)
        {
            ReadOnlySpan<byte> rest = line[1..];
            switch (line[0])
            {
                case 1 or 2:
                    return new ScpErrorRecord(line[0] == 2, ScpText.Printable(rest));
                case (byte)'E' when rest.IsEmpty:
                    return new ScpEndRecord();
                case (byte)'T':
                    if (TryNumber(ref rest, ScpText.MaxTime, out long modified) && TryNumber(ref rest, 999_999, out _)
                        && TryNumber(ref rest, ScpText.MaxTime, out long accessed) && TryNumber(ref rest, 999_999, out _, last: true))
                    {
                        return new ScpTimesRecord(modified, accessed);
                    }

                    break;
                case (byte)'C' or (byte)'D':
                    if (rest.Length > 5 && rest[4] == ' ' && TryMode(rest[..4], out int mode))
                    {
                        rest = rest[5..];
                        if (TryNumber(ref rest, long.MaxValue, out long size) && !rest.IsEmpty)
                        {
                            string name;
                            try
                            {
                                name = ScpText.Strict.GetString(rest);
                            }
                            catch (ArgumentException)
                            {
                                throw new SshScpException($"The server sent a file name that is not UTF-8: \"{ScpText.Printable(rest)}\".");
                            }

                            // Set-user-ID, set-group-ID and sticky bits are not the sender's to give.
                            mode &= 0x1FF;
                            return line[0] == 'C' ? new ScpFileRecord(mode, size, name) : new ScpDirectoryRecord(mode, name);
                        }
                    }

                    break;
            }
        }

        throw new SshScpException($"The server sent something that is not an scp record: \"{ScpText.Printable(line)}\".");
    }

    private static bool TryMode(ReadOnlySpan<byte> digits, out int mode)
    {
        mode = 0;
        foreach (byte digit in digits)
        {
            if (digit is < (byte)'0' or > (byte)'7')
            {
                return false;
            }

            mode = (mode * 8) + (digit - '0');
        }

        return true;
    }

    /// <summary>Decimal digits, then a space unless <paramref name="last"/>.</summary>
    private static bool TryNumber(ref ReadOnlySpan<byte> text, long maximum, out long value, bool last = false)
    {
        value = 0;
        int i = 0;
        for (; i < text.Length && text[i] is >= (byte)'0' and <= (byte)'9'; i++)
        {
            int digit = text[i] - '0';
            if (value > (maximum - digit) / 10)
            {
                return false;
            }

            value = (value * 10) + digit;
        }

        if (i == 0 || (last ? i != text.Length : i >= text.Length || text[i] != ' '))
        {
            return false;
        }

        text = text[(last ? i : i + 1)..];
        return true;
    }
}
