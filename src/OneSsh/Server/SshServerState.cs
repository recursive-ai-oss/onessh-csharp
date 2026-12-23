using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace RecursiveAI.OneSsh.Server;

/// <summary>What all connections served with one <see cref="SshServerSettings"/> share: the connection limits, the sessions each
/// principal holds, and the audit sink.</summary>
internal sealed class SshServerState
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, int> _sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _listeners = new(StringComparer.Ordinal);
    private readonly Dictionary<IPAddress, int> _sources = [];
    private readonly Func<int, int> _random;
    private int _connections;
    private int _unauthenticated;

    public SshServerState(SshServerSettings settings, TimeProvider? timeProvider = null, Func<int, int>? random = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        SshServerLimits limits = settings.ServerLimits;
        if (settings.HostKeys.IsDefaultOrEmpty)
        {
            throw new ArgumentException("A server needs at least one host key.", nameof(settings));
        }

        if (limits.MaxConnections < 1 || limits.MaxStartupsBegin < 0 || limits.MaxStartupsFull < 1
            || limits.MaxStartupsFull < limits.MaxStartupsBegin || limits.MaxStartupsRate is < 0 or > 100 || limits.MaxStartupsPerSource < 0 || limits.MaxSessionsPerPrincipal < 0
            || limits.MaxListenersPerConnection < 0 || limits.MaxListenersPerPrincipal < 0 || limits.ForwardConnectTimeout <= TimeSpan.Zero
            || settings.X11DisplayOffset is < 0 or > X11.XDisplay.MaxNumber)
        {
            throw new ArgumentException("The server limits are inconsistent.", nameof(settings));
        }

        Settings = settings;
        Time = timeProvider ?? TimeProvider.System;
        _random = random ?? RandomNumberGenerator.GetInt32;
    }

    public SshServerSettings Settings { get; }

    public TimeProvider Time { get; }

    /// <summary>Resolves the names of forwarding destinations; tests replace it.</summary>
    public Func<string, CancellationToken, Task<IPAddress[]>> Resolve { get; init; } = Dns.GetHostAddressesAsync;

    // What one source is: an IPv4 address, or an IPv6 /64, the least a site is usually given.
    private static IPAddress? SourceOf(EndPoint? endPoint)
    {
        if (endPoint is not IPEndPoint { Address: var address })
        {
            return null;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address;
        }

        byte[] network = address.GetAddressBytes();
        network.AsSpan(8).Clear();
        return new IPAddress(network);
    }

    /// <summary>Counts a new connection in, or returns null when it is to be dropped; <paramref name="refusal"/> then says why.</summary>
    public Admission? TryAdmit(out string? refusal, EndPoint? remoteEndPoint = null)
    {
        SshServerLimits limits = Settings.ServerLimits;
        IPAddress? source = SourceOf(remoteEndPoint);
        int perSource = limits.MaxStartupsPerSource ?? Math.Max(1, limits.MaxStartupsBegin - 1);
        lock (_lock)
        {
            if (_connections >= limits.MaxConnections)
            {
                refusal = "too many connections";
                return null;
            }

            // MaxStartups start:rate:full (sshd_config(5)): from start unauthenticated connections a new one is refused with
            // probability rate percent, rising linearly to certainty at full.
            // Before the drop by number, so that a source over its share costs the others nothing.
            if (source is not null && perSource > 0 && _sources.GetValueOrDefault(source) >= perSource)
            {
                refusal = "too many unauthenticated connections from this address";
                return null;
            }

            if (_unauthenticated >= limits.MaxStartupsFull
                || (_unauthenticated >= limits.MaxStartupsBegin && _random(100) < DropPercent(limits, _unauthenticated)))
            {
                refusal = "too many unauthenticated connections";
                return null;
            }

            _connections++;
            _unauthenticated++;
            if (source is not null)
            {
                _sources[source] = _sources.GetValueOrDefault(source) + 1;
            }
        }

        refusal = null;
        return new Admission(this, source);
    }

    internal static int DropPercent(SshServerLimits limits, int unauthenticated) =>
        unauthenticated < limits.MaxStartupsBegin ? 0
        : unauthenticated >= limits.MaxStartupsFull ? 100
        : limits.MaxStartupsRate + (int)((100L - limits.MaxStartupsRate) * (unauthenticated - limits.MaxStartupsBegin)
            / (limits.MaxStartupsFull - limits.MaxStartupsBegin));

    /// <summary>Takes one of the principal's session slots; false when they are all in use.</summary>
    public bool TryStartSession(SshPrincipal principal) => TryTake(_sessions, principal, Settings.ServerLimits.MaxSessionsPerPrincipal);

    public void EndSession(SshPrincipal principal) => Give(_sessions, principal);

    /// <summary>The same for the principal's forwarding listeners.</summary>
    public bool TryStartListener(SshPrincipal principal) => TryTake(_listeners, principal, Settings.ServerLimits.MaxListenersPerPrincipal);

    public void EndListener(SshPrincipal principal) => Give(_listeners, principal);

    private bool TryTake(Dictionary<string, int> counts, SshPrincipal principal, int limit)
    {
        lock (_lock)
        {
            int held = counts.GetValueOrDefault(principal.Name);
            if (held >= limit)
            {
                return false;
            }

            counts[principal.Name] = held + 1;
            return true;
        }
    }

    private void Give(Dictionary<string, int> counts, SshPrincipal principal)
    {
        lock (_lock)
        {
            if (counts.GetValueOrDefault(principal.Name) > 1)
            {
                counts[principal.Name]--;
            }
            else
            {
                counts.Remove(principal.Name);
            }
        }
    }

    public void Audit(SshAuditEvent auditEvent)
    {
        try
        {
            Settings.Audit?.Record(auditEvent);
        }
        catch (Exception)
        {
            // A failing sink must not take connections down with it.
        }
    }

    /// <summary>One admitted connection. Dispose it when the connection ends.</summary>
    internal sealed class Admission(SshServerState state, IPAddress? source) : IDisposable
    {
        private bool _unauthenticated = true;
        private bool _open = true;

        public void Authenticated()
        {
            lock (state._lock)
            {
                if (_unauthenticated)
                {
                    _unauthenticated = false;
                    state._unauthenticated--;
                    if (source is not null)
                    {
                        if (state._sources[source] > 1)
                        {
                            state._sources[source]--;
                        }
                        else
                        {
                            state._sources.Remove(source);
                        }
                    }
                }
            }
        }

        public void Dispose()
        {
            Authenticated();
            lock (state._lock)
            {
                if (_open)
                {
                    _open = false;
                    state._connections--;
                }
            }
        }
    }
}
