using System.Runtime.Versioning;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>An agent key that is looked up only when it has to sign, so that offering many keys costs one listing. Once the agent
/// stops answering, the other keys that share this one's <see cref="Agent"/> fail at once and do not wait in turn.</summary>
[UnsupportedOSPlatform("browser")]
internal sealed class AgentSigningKey(AgentSigningKey.Agent agent, SshPublicKey key) : ISigningKey
{
    /// <summary>An agent and whether it has stopped answering.</summary>
    internal sealed class Agent(SshAgentClient client)
    {
        public SshAgentClient Client => client;

        public volatile bool Silent;

        /// <summary>How long a signature over a bound socket may take; the client's own setting cannot be read from it.</summary>
        public TimeSpan SignTimeout { get; init; } = new SshAgentOptions().OperationTimeout;
    }

    private byte[]? _binding;

    /// <summary>The same key for a login to one server: the agent is told which before it is asked to sign.</summary>
    public AgentSigningKey Bound(byte[] binding) => new(agent, key) { _binding = binding };

    public PublicKeyInfo PublicKey { get; } = key.ToPublicKeyInfo();

    public KeyCapabilities Capabilities => KeyCapabilities.Sign;

    public SignatureSpec DefaultSpec => key.Type == SshKeyType.Rsa ? SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512) : SignatureSpec.DefaultFor(PublicKey);

    // The agent never makes the SHA-1 ssh-rsa signature for us.
    public bool Supports(SignatureSpec spec) => key.Type != SshKeyType.Rsa
        || (spec.Kind == SignatureKind.RsaPkcs1 && (spec.Hash == HashAlgorithmName.SHA256 || spec.Hash == HashAlgorithmName.SHA512));

    public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, SignatureSpec spec, CancellationToken cancellationToken = default)
    {
        if (agent.Silent)
        {
            throw new AgentUnavailableException(null, "The ssh-agent stopped answering.");
        }

        try
        {
            if (_binding is null)
            {
                return await SignAsync(agent.Client, data, spec, cancellationToken).ConfigureAwait(false);
            }

            await using var socket = BoundAgentSocket.Start(agent.Client.SocketPath, _binding);
            var bound = new SshAgentClient(new SshAgentOptions { SocketPath = socket.Path, OperationTimeout = agent.SignTimeout });
            return await SignAsync(bound, data, spec, cancellationToken).ConfigureAwait(false);
        }
        catch (AgentUnavailableException)
        {
            agent.Silent = true;
            throw;
        }
    }

    // A bound agent lists only the keys it allows for that server, so a key it does not allow is not found.
    private async ValueTask<byte[]> SignAsync(SshAgentClient client, ReadOnlyMemory<byte> data, SignatureSpec spec, CancellationToken cancellationToken)
    {
        using SshAgentKey held = await client.GetKeyAsync(key, cancellationToken).ConfigureAwait(false);
        return await held.SignAsync(data, spec, cancellationToken).ConfigureAwait(false);
    }

    public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec) => SignAsync(data.ToArray(), spec).AsTask().GetAwaiter().GetResult();

    public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("An ssh-agent hashes the data itself.");

    public void Dispose()
    {
    }

    /// <summary>The keys and user certificates a listing offers that can sign here, in the agent's order. Security keys cannot
    /// yet, and a host certificate logs nobody in.</summary>
    public static IEnumerable<AgentEntry> Usable(IEnumerable<SshAgentIdentity> identities)
    {
        foreach (SshAgentIdentity identity in identities)
        {
            if (identity.PublicKey is not { Type: SshKeyType.Rsa or SshKeyType.Ed25519 or SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521 } held)
            {
                continue;
            }

            if (identity.KeyBlob.Span.SequenceEqual(held.Blob.Span))
            {
                yield return new AgentEntry(held, null, identity.KeyBlob);
            }
            else if (SshCertificate.TryParse(identity.KeyBlob.Span, out SshCertificate? certificate)
                && certificate!.CertificateType == SshCertificateType.User)
            {
                yield return new AgentEntry(held, certificate, identity.KeyBlob);
            }
        }
    }
}

/// <summary>A key or certificate an agent offers.</summary>
/// <param name="Key">The key; the certified key of a certificate.</param>
/// <param name="Certificate">The certificate, or null.</param>
/// <param name="Blob">The entry as the agent holds it.</param>
internal sealed record AgentEntry(SshPublicKey Key, SshCertificate? Certificate, ReadOnlyMemory<byte> Blob);
