using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh;

/// <summary>What the two sides of a connection agreed at its latest key exchange. A rekey makes a new one.</summary>
/// <param name="Algorithms">The key exchange, host key algorithm, ciphers, MACs and compression in each direction, and whether
/// strict key exchange is on.</param>
/// <param name="PeerIdentification">The peer's identification string, for example <c>SSH-2.0-OpenSSH_10.6</c>. Untrusted text:
/// strip control characters before showing it.</param>
/// <param name="HostKey">The server's host key: on a client the one the verifier accepted, on a server the one it signed with.</param>
/// <param name="HostCertificate">The host certificate that was presented with the key, or null.</param>
public sealed record SshTransportInfo(
    SshNegotiatedAlgorithms Algorithms, string PeerIdentification, SshPublicKey HostKey, SshCertificate? HostCertificate);
