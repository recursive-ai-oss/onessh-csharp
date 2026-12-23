using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>
/// What one side sent in clear before the first keys: its identification string and its first KEXINIT (RFC 4253 §4.2, §7.1).
/// The library under test does not report these, and reading them off the wire also shows what the peer offered.
/// </summary>
internal sealed class Greeting
{
    private const int Capture = 64 * 1024;
    private readonly List<byte> _bytes = [];
    private bool _done;

    public string? Identification { get; private set; }

    public IReadOnlyList<string[]>? Offer { get; private set; }

    public void Add(ReadOnlySpan<byte> data)
    {
        lock (_bytes)
        {
            if (_done)
            {
                return;
            }

            _bytes.AddRange(data[..Math.Min(data.Length, Capture - _bytes.Count)]);
            _done = Parse() || _bytes.Count >= Capture;
        }
    }

    private bool Parse()
    {
        ReadOnlySpan<byte> rest = CollectionsMarshal.AsSpan(_bytes);
        while (true)
        {
            int end = rest.IndexOf((byte)'\n');
            if (end < 0)
            {
                return false;
            }

            string line = Encoding.UTF8.GetString(rest[..end]).TrimEnd('\r');
            rest = rest[(end + 1)..];
            if (line.StartsWith("SSH-", StringComparison.Ordinal))
            {
                Identification = line;
                break;
            }
        }

        if (rest.Length < 4)
        {
            return false;
        }

        uint length = BinaryPrimitives.ReadUInt32BigEndian(rest);
        if (length > Capture || rest.Length < 4 + (int)length)
        {
            return length > Capture;
        }

        // padding_length, message number 20, a 16-byte cookie, then ten name-lists.
        ReadOnlySpan<byte> payload = rest.Slice(5, (int)length - 1 - rest[4]);
        if (payload.Length < 17 || payload[0] != 20)
        {
            return true;
        }

        payload = payload[17..];
        var lists = new List<string[]>(10);
        for (int i = 0; i < 10 && payload.Length >= 4; i++)
        {
            int size = (int)BinaryPrimitives.ReadUInt32BigEndian(payload);
            lists.Add(Encoding.ASCII.GetString(payload.Slice(4, size)).Split(',', StringSplitOptions.RemoveEmptyEntries));
            payload = payload[(4 + size)..];
        }

        Offer = lists;
        return true;
    }
}

/// <summary>The two greetings of one connection, and what RFC 4253 §7.1 makes of them.</summary>
internal sealed class Handshake
{
    public Greeting Client { get; } = new();

    public Greeting Server { get; } = new();

    private string Chosen(int list) =>
        Client.Offer is { } ours && Server.Offer is { } theirs && ours.Count > list && theirs.Count > list
            ? ours[list].FirstOrDefault(name => theirs[list].Contains(name, StringComparer.Ordinal)) ?? "-"
            : "-";

    private string Mac(int cipher, int mac) =>
        Chosen(cipher) is var name && (name.Contains("gcm", StringComparison.Ordinal) || name.StartsWith("chacha20", StringComparison.Ordinal))
            ? "implicit"
            : Chosen(mac);

    /// <summary>The negotiated names, in the client-to-server and server-to-client directions.</summary>
    public IReadOnlyList<(string Name, string Value)> Negotiated() =>
    [
        ("kex", Chosen(0)),
        ("hostkey", Chosen(1)),
        ("cipher_cs", Chosen(2)),
        ("cipher_sc", Chosen(3)),
        ("mac_cs", Mac(2, 4)),
        ("mac_sc", Mac(3, 5)),
        ("compression", Chosen(6)),
        ("strict_kex", Server.Offer is { Count: > 0 } offer && offer[0].Contains("kex-strict-s-v00@openssh.com") ? "yes" : "no"),
    ];
}

/// <summary>A transport that copies what crosses it into a <see cref="Handshake"/>. Used on the client's side.</summary>
internal sealed class RecordingStream(Stream inner, Handshake handshake) : Stream
{
    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        handshake.Server.Add(buffer.Span[..read]);
        return read;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        handshake.Client.Add(buffer.Span);
        return inner.WriteAsync(buffer, cancellationToken);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}
