using System.Collections.Immutable;
using System.Text;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Who authenticated, as the application names them. Authorization and audit are about the principal, not the SSH user
/// name.</summary>
public sealed record SshPrincipal
{
    /// <summary>Creates a principal.</summary>
    public SshPrincipal(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        Name = name;
    }

    /// <summary>The application's name for them.</summary>
    public string Name { get; }

    /// <summary>Anything else the application wants carried to its handlers.</summary>
    public ImmutableDictionary<string, string> Attributes { get; init; } = ImmutableDictionary<string, string>.Empty;

    /// <summary>
    /// An object of the application's own, carried to session handlers on <see cref="SshSessionContext.Principal"/>. It is left out of
    /// <see cref="ToString"/> and audit events, and never logged.
    /// <para>When it is <see cref="IAsyncDisposable"/> or <see cref="IDisposable"/> the server owns it from the moment the
    /// authenticator returns it and disposes it once (<see cref="IAsyncDisposable"/> first): after the connection has ended and its
    /// session handlers have returned, or, if it never comes into use (a key query, a refused or failed login, an answer that comes
    /// too late), once the client has authenticated or the connection ends. A handler that ignores its cancellation delays the
    /// disposal until it returns. Give each accepted attempt its own object: one shared between connections is disposed when the
    /// first of them ends. An exception from disposing is ignored.</para>
    /// </summary>
    public object? State { get; init; }

    // Audit events outlive the connection and get logged.
    internal SshPrincipal WithoutState() => State is null ? this : this with { State = null };

    // Keeps State out of ToString, which records would otherwise print.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Name = ").Append(Name).Append(", Attributes = ").Append(Attributes);
        return true;
    }
}
