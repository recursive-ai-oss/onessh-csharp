using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Client;

/// <summary>ssh_config(5) <c>CheckHostIP</c>, as observed with OpenSSH 10.6: the address connected to is looked up beside the
/// name. A key that differs from the one on file for the address is refused unless checking is off, and a trusted key is added
/// under an address that has none. Loopback addresses, certificates and connections that do not open TCP themselves are left
/// alone.</summary>
internal sealed class CheckHostIpVerifier(
    ISshHostKeyVerifier inner,
    Func<SshHostKeyContext, CancellationToken, ValueTask<List<SshKnownHostEntry>>> read,
    Func<SshHostKeyContext, CancellationToken, ValueTask<List<SshKnownHostEntry>>> readByAddress,
    string? userFile, bool hash, bool strict) : ISshHostKeyVerifier
{
    public async ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
    {
        if (AddressOf(context) is not { } byAddress)
        {
            return await inner.VerifyAsync(context, cancellationToken).ConfigureAwait(false);
        }

        KnownHostsEvaluator.Result address = KnownHostsEvaluator.Evaluate(
            await readByAddress(byAddress, cancellationToken).ConfigureAwait(false), byAddress);
        if (address.Decision.Status == SshHostKeyStatus.Revoked)
        {
            return address.Decision;
        }

        if (address.Decision.Status == SshHostKeyStatus.Mismatch && strict)
        {
            // Judged before the name is, so that a new name is not recorded for a key that is then refused.
            SshHostKeyStatus name = KnownHostsEvaluator.Evaluate(
                await read(context, cancellationToken).ConfigureAwait(false), context).Decision.Status;
            if (name is SshHostKeyStatus.Trusted or SshHostKeyStatus.Unknown)
            {
                return new SshHostKeyDecision(SshHostKeyStatus.Mismatch,
                    $"{address.Decision.TrustedEntry} (the key on file for the address {byAddress.Host} differs; CheckHostIP)")
                {
                    CertificateProblem = address.Decision.CertificateProblem,
                };
            }
        }

        SshHostKeyDecision decision = await inner.VerifyAsync(context, cancellationToken).ConfigureAwait(false);
        if (decision.Status == SshHostKeyStatus.Trusted && address is { HasEntry: false, Decision.Status: SshHostKeyStatus.Unknown }
            && userFile is not (null or "/dev/null"))
        {
            await KnownHostsFile.UpdateAsync(
                userFile,
                content => KnownHostsEvaluator.Evaluate(SshKnownHosts.Parse(userFile, content), byAddress).HasEntry
                    ? null
                    : SshKnownHosts.Append(content, byAddress.Host, byAddress.Port, byAddress.HostKey, hash),
                cancellationToken).ConfigureAwait(false);
        }

        return decision;
    }

    public IReadOnlyList<string> PreferredAlgorithms(string host, int port) => inner.PreferredAlgorithms(host, port);

    public ValueTask<bool> WantsHostKeyProofAsync(
        SshHostKeyContext context, IReadOnlyList<SshPublicKey> announced, CancellationToken cancellationToken) =>
        // Rotation rewrites what is on file for the name only, and the address's lines would then refuse the new keys.
        AddressOf(context) is null ? inner.WantsHostKeyProofAsync(context, announced, cancellationToken) : new(false);

    public ValueTask UpdateHostKeysAsync(SshHostKeyContext context, IReadOnlyList<SshPublicKey> hostKeys, CancellationToken cancellationToken) =>
        AddressOf(context) is null ? inner.UpdateHostKeysAsync(context, hostKeys, cancellationToken) : default;

    // The context as it is looked up by address, or null when there is nothing to check.
    private static SshHostKeyContext? AddressOf(SshHostKeyContext context)
    {
        if (context.Certificate is not null || context.Peer is not { } peer)
        {
            return null;
        }

        IPAddress address = peer.Address.IsIPv4MappedToIPv6 ? peer.Address.MapToIPv4() : peer.Address;
        string text = address.ToString();
        return IPAddress.IsLoopback(address) || text.Equals(context.Host, StringComparison.OrdinalIgnoreCase)
            ? null
            : context with { Host = text, Port = peer.Port };
    }
}
