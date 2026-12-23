using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Messages;

namespace OneSsh.Fuzz;

/// <summary>The message codecs. Byte 0 picks a decoder and the rest is the body after the message number. Only
/// <see cref="SshProtocolException"/> may escape a decoder, and what decodes must re-encode to a stable form.</summary>
internal static class CodecTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        (SshMessageNumber number, MessageDecoders.Decoder decode) = MessageDecoders.All[data[0] % MessageDecoders.All.Length];
        var payload = new byte[data.Length];
        data[1..].CopyTo(payload.AsSpan(1));
        payload[0] = (byte)number;
        byte[] first;
        try
        {
            ISshMessage message = decode(payload);
            first = MessageDecoders.Encode(message);
            if (message is ChannelRequestMessage { Request: PtyRequest pty })
            {
                SshTerminalModes.Parse(pty.Modes.Span);
            }
        }
        catch (SshProtocolException)
        {
            return;
        }

        byte[] second = MessageDecoders.Encode(decode(first));
        if (!first.AsSpan().SequenceEqual(second))
        {
            throw new InvalidOperationException($"message {(byte)number} does not re-encode stably");
        }
    }

    public static void WriteSeeds(string directory)
    {
        Directory.CreateDirectory(directory);
        for (int i = 0; i < MessageDecoders.All.Length; i++)
        {
            // A few zero and small fields: enough for libFuzzer to start from each decoder.
            foreach (int length in (int[])[0, 4, 13, 64])
            {
                var seed = new byte[length + 1];
                seed[0] = (byte)i;
                File.WriteAllBytes(Path.Combine(directory, $"d{i}-{length}"), seed);
            }
        }
    }
}
