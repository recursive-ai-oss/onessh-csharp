using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>
/// One login attempt against a public server with a key it has never seen: <c>servers --key FILE [user@]host ...</c>. No
/// account is needed. The expected end is a refused login, which shows that key exchange, the host key signature, packet
/// protection and the authentication layer all worked. The host key shown is trusted for that connection only.
/// </summary>
internal static class RealServers
{
    public static async Task<int> RunAsync(string keyFile, IReadOnlyList<string> destinations)
    {
        byte[] key = File.ReadAllBytes(keyFile);
        foreach (string destination in destinations)
        {
            int at = destination.LastIndexOf('@');
            string user = destination[..Math.Max(at, 0)];
            string host = destination[(at + 1)..];
            SshAlgorithmPreferences algorithms = SshAlgorithms.Default(SshRole.Client);
            var optedIn = new List<string>();

            // A negotiation error ends before any login; take the opt-in it names, a few times at most.
            for (int attempt = 0; attempt < 5; attempt++)
            {
                SshNegotiationException? refused = await TryAsync(host, user, key, algorithms, optedIn).ConfigureAwait(false);
                if (refused?.OptIn is not { } optIn)
                {
                    break;
                }

                optedIn.Add($"{refused.Category}:{optIn}");
                algorithms = refused.Category switch
                {
                    SshAlgorithmCategory.KeyExchange => algorithms with { KeyExchange = algorithms.KeyExchange.Add(optIn) },
                    SshAlgorithmCategory.HostKey => algorithms with { HostKey = algorithms.HostKey.Add(optIn) },
                    SshAlgorithmCategory.Cipher => algorithms with { Ciphers = algorithms.Ciphers.Add(optIn) },
                    SshAlgorithmCategory.Mac => algorithms with { Macs = algorithms.Macs.Add(optIn) },
                    _ => algorithms,
                };
            }
        }

        return 0;
    }

    private static async Task<SshNegotiationException?> TryAsync(
        string host, string user, byte[] key, SshAlgorithmPreferences algorithms, IReadOnlyList<string> optedIn)
    {
        var handshake = new Handshake();
        string hostKey = "-";
        var settings = new SshClientSettings
        {
            Host = host,
            UserName = user,
            Algorithms = algorithms,
            Credentials = [SshCredential.Key(SshKeyFile.Read(key))],
            ConnectTimeout = TimeSpan.FromSeconds(30),
            HostKeyVerifier = SshHostKeyVerifiers.Callback((context, _) =>
            {
                hostKey = $"{context.HostKey.TypeName} {context.HostKey.Fingerprint}";
                return ValueTask.FromResult(new SshHostKeyDecision(SshHostKeyStatus.Trusted));
            }),
            OpenTransport = async cancellationToken =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(host, 22, cancellationToken).ConfigureAwait(false);
                return new RecordingStream(new NetworkStream(socket, ownsSocket: true), handshake);
            },
        };

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        string outcome;
        SshNegotiationException? negotiation = null;
        try
        {
            await using SshConnection connection = await SshConnection.ConnectAsync(settings, timeout.Token).ConfigureAwait(false);
            outcome = "logged in";
        }
        catch (SshAuthenticationException e)
        {
            outcome = $"login refused; tried {string.Join(',', e.MethodsTried)}; server allows {string.Join(',', e.MethodsAllowed)}";
        }
        catch (SshNegotiationException e)
        {
            negotiation = e;
            outcome = e.Message;
        }
#pragma warning disable CA1031 // Every other end is a finding to write down.
        catch (Exception e)
#pragma warning restore CA1031
        {
            outcome = $"{e.GetType().Name}: {e.Message}";
        }

        using var line = new MemoryStream();
        using (var json = new Utf8JsonWriter(line))
        {
            json.WriteStartObject();
            json.WriteString("server", host);
            json.WriteString("version", handshake.Server.Identification);
            json.WriteString("opted_in", string.Join(' ', optedIn));
            foreach ((string name, string value) in handshake.Negotiated())
            {
                json.WriteString(name, value);
            }

            json.WriteString("host_key", hostKey);
            json.WriteString("outcome", outcome);
            if (handshake.Server.Offer is { Count: >= 8 } offer)
            {
                json.WriteString("offer_kex", string.Join(',', offer[0]));
                json.WriteString("offer_hostkey", string.Join(',', offer[1]));
                json.WriteString("offer_cipher", string.Join(',', offer[3]));
                json.WriteString("offer_mac", string.Join(',', offer[5]));
            }

            json.WriteEndObject();
        }

        Console.WriteLine(Encoding.UTF8.GetString(line.ToArray()));
        return negotiation;
    }
}
