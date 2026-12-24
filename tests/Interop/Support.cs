using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>A row found nothing to test: the peer, or this driver of it, lacks what the row needs.</summary>
internal sealed class NotApplicableException(string reason) : Exception(reason);

/// <summary>A row's expectation did not hold.</summary>
internal sealed class RowFailedException(string reason) : Exception(reason);

internal sealed record Output(int Code, byte[] Stdout, string Stderr)
{
    public string Text => Encoding.UTF8.GetString(Stdout);

    public string Summary => $"exit {Code}: {Tail(Stderr.Length > 0 ? Stderr : Text)}";

    public static string Tail(string text)
    {
        string flat = string.Join(" | ", text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => !line.StartsWith("debug", StringComparison.Ordinal)));
        return flat.Length > 500 ? flat[^500..] : flat;
    }
}

/// <summary>A child process with its output collected. Disposal ends it and what it started.</summary>
internal sealed class Child : IAsyncDisposable
{
    private readonly Process _process;
    private readonly MemoryStream _stdout = new();
    private readonly StringBuilder _stderr = new();
    private readonly Task _readOutput;
    private readonly Task _readError;

    private Child(Process process)
    {
        _process = process;
        _readOutput = Task.Run(ReadOutputAsync);
        _readError = Task.Run(async () =>
        {
            while (await process.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                lock (_stderr)
                {
                    _stderr.Append(line).Append('\n');
                }
            }
        });
    }

    public bool HasExited => _process.HasExited;

    /// <summary>Whether standard output so far holds this text.</summary>
    public bool Printed(string text)
    {
        lock (_stdout)
        {
            return _stdout.GetBuffer().AsSpan(0, (int)_stdout.Length).IndexOf(Encoding.UTF8.GetBytes(text)) >= 0;
        }
    }

    private async Task ReadOutputAsync()
    {
        byte[] buffer = new byte[64 * 1024];
        int count;
        while ((count = await _process.StandardOutput.BaseStream.ReadAsync(buffer).ConfigureAwait(false)) > 0)
        {
            lock (_stdout)
            {
                _stdout.Write(buffer, 0, count);
            }
        }
    }

    public string Log
    {
        get
        {
            lock (_stderr)
            {
                return _stderr.ToString();
            }
        }
    }

    public static Child Start(Command command)
    {
        var start = new ProcessStartInfo(command.Program)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = command.Directory,
        };
        foreach (string argument in command.Arguments)
        {
            start.ArgumentList.Add(argument);
        }

        // Nothing of the user's own SSH state reaches a peer.
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("SSH_ASKPASS");
        foreach ((string name, string? value) in command.Environment)
        {
            if (value is null)
            {
                start.Environment.Remove(name);
            }
            else
            {
                start.Environment[name] = value;
            }
        }

        return new Child(Process.Start(start) ?? throw new InvalidOperationException($"{command.Program} did not start."));
    }

    /// <summary>Writes the input, closes standard input unless told to keep it, and waits for the end.</summary>
    public async Task<Output> FinishAsync(byte[]? input, CancellationToken cancellationToken)
    {
        try
        {
            if (input is not null)
            {
                await _process.StandardInput.BaseStream.WriteAsync(input, cancellationToken).ConfigureAwait(false);
            }

            _process.StandardInput.Close();
        }
        catch (IOException)
        {
            // The program ended without reading its input; its status says why.
        }

        await _process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        await Task.WhenAll(_readOutput, _readError).WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Output(_process.ExitCode, _stdout.ToArray(), Log);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            _process.Kill(entireProcessTree: true);
            await _process.WaitForExitAsync().ConfigureAwait(false);
            await Task.WhenAll(_readOutput, _readError).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (Exception e) when (e is InvalidOperationException or TimeoutException or IOException)
        {
            // Already gone.
        }

        _process.Dispose();
        await _stdout.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>A program to run: path, arguments, and the environment variables it gets beyond ours (null removes one).</summary>
internal sealed class Command(string program, params string[] arguments)
{
    public string Program { get; set; } = program;

    public List<string> Arguments { get; } = [.. arguments];

    public Dictionary<string, string?> Environment { get; } = [];

    public string Directory { get; set; } = "";

    public Command Add(params string[] more)
    {
        Arguments.AddRange(more);
        return this;
    }
}

/// <summary>Loopback helpers: free ports, waiting for a listener, echo servers and round trips through a forwarding.</summary>
internal static class Net
{
    public static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>Whether something listens on the port, without connecting to it: some servers serve one connection only.</summary>
    public static bool IsListening(int port)
    {
        string suffix = ":" + port.ToString("X4", CultureInfo.InvariantCulture);
        foreach (string table in (string[])["/proc/net/tcp", "/proc/net/tcp6"])
        {
            foreach (string line in File.ReadLines(table).Skip(1))
            {
                string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length > 3 && fields[3] == "0A" && fields[1].EndsWith(suffix, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static async Task WaitAsync(Func<bool> ready, Child? child, string what, CancellationToken cancellationToken)
    {
        var watch = Stopwatch.StartNew();
        while (!ready())
        {
            if (child is { HasExited: true } || watch.Elapsed > TimeSpan.FromSeconds(15))
            {
                throw new RowFailedException($"{what} did not come up: {Output.Tail(child?.Log ?? "")}");
            }

            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }
    }

    public static async Task<Stream> ConnectAsync(EndPoint endPoint, CancellationToken cancellationToken)
    {
        var socket = endPoint is UnixDomainSocketEndPoint
            ? new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified)
            : new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(endPoint, cancellationToken).ConfigureAwait(false);
        return new NetworkStream(socket, ownsSocket: true);
    }

    /// <summary>Sends 256 KiB of random bytes and expects them back.</summary>
    public static async Task RoundTripAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] sent = RandomNumberGenerator.GetBytes(256 * 1024);
        byte[] received = new byte[sent.Length];
        Task write = stream.WriteAsync(sent, cancellationToken).AsTask();
        await stream.ReadExactlyAsync(received, cancellationToken).ConfigureAwait(false);
        await write.ConfigureAwait(false);
        if (!sent.AsSpan().SequenceEqual(received))
        {
            throw new RowFailedException("the bytes that came back are not the bytes sent");
        }
    }

    public static async Task RoundTripAsync(EndPoint endPoint, CancellationToken cancellationToken)
    {
        await using Stream stream = await ConnectAsync(endPoint, cancellationToken).ConfigureAwait(false);
        await RoundTripAsync(stream, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A SOCKS5 CONNECT without authentication (RFC 1928) to a loopback port, then a round trip.</summary>
    public static async Task SocksRoundTripAsync(int proxy, int target, CancellationToken cancellationToken)
    {
        await using Stream stream = await ConnectAsync(new IPEndPoint(IPAddress.Loopback, proxy), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, cancellationToken).ConfigureAwait(false);
        byte[] reply = new byte[10];
        await stream.ReadExactlyAsync(reply.AsMemory(0, 2), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, (byte)(target >> 8), (byte)target }, cancellationToken).ConfigureAwait(false);
        await stream.ReadExactlyAsync(reply, cancellationToken).ConfigureAwait(false);
        if (reply[1] != 0)
        {
            throw new RowFailedException($"the SOCKS proxy answered {reply[1]}");
        }

        await RoundTripAsync(stream, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>Echoes what each connection sends, on a loopback TCP port or a Unix socket.</summary>
internal sealed class EchoServer : IAsyncDisposable
{
    private readonly Socket _listener;
    private readonly Task _accept;

    public EchoServer(EndPoint endPoint)
    {
        _listener = endPoint is UnixDomainSocketEndPoint
            ? new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified)
            : new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        _listener.Bind(endPoint);
        _listener.Listen();
        _accept = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndPoint!).Port;

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                Socket socket = await _listener.AcceptAsync().ConfigureAwait(false);
                _ = EchoAsync(socket);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // Closed.
        }
    }

    private static async Task EchoAsync(Socket socket)
    {
        try
        {
            await using var stream = new NetworkStream(socket, ownsSocket: true);
            await stream.CopyToAsync(stream).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            // The other side went away.
        }
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Dispose();
        await _accept.ConfigureAwait(false);
    }
}

/// <summary>
/// A loopback TCP relay in front of a server, which keeps what each side sent before the first keys. It serves both directions of
/// the matrix, so the negotiated names are read the same way whoever is on which side.
/// </summary>
internal sealed class Relay : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentBag<TcpClient> _open = [];
    private readonly int _target;
    private int _connections;

    public Relay(int target)
    {
        _target = target;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = AcceptAsync();
    }

    public int Port { get; }

    /// <summary>The greetings of the last connection made, or of the first when nothing connected yet.</summary>
    public Handshake Handshake { get; private set; } = new();

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                var server = new TcpClient();
                _open.Add(client);
                _open.Add(server);
                Handshake handshake = Interlocked.Increment(ref _connections) == 1 ? Handshake : (Handshake = new Handshake());
                await server.ConnectAsync(IPAddress.Loopback, _target).ConfigureAwait(false);
                _ = PumpAsync(client, server, handshake.Client);
                _ = PumpAsync(server, client, handshake.Server);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // Closed.
        }
    }

    private static async Task PumpAsync(TcpClient from, TcpClient to, Greeting greeting)
    {
        try
        {
            byte[] buffer = new byte[64 * 1024];
            NetworkStream input = from.GetStream(), output = to.GetStream();
            int read;
            while ((read = await input.ReadAsync(buffer).ConfigureAwait(false)) > 0)
            {
                greeting.Add(buffer.AsSpan(0, read));
                await output.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
            }

            to.Client.Shutdown(SocketShutdown.Send);
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // One side went away.
        }
    }

    public ValueTask DisposeAsync()
    {
        _listener.Dispose();
        foreach (TcpClient client in _open)
        {
            client.Dispose();
        }

        return ValueTask.CompletedTask;
    }
}
