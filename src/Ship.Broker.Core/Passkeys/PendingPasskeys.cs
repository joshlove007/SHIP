using System.Collections.Concurrent;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

/// <summary>
/// Registrations waiting for the browser's answer: one per portal session, used once, gone after a few minutes. In memory, so
/// a restart just means starting again.
/// </summary>
public sealed class PendingPasskeys(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private const int MaxEntries = 1000;

    private sealed record Pending(Guid User, PasskeyRegistrationStart Start, DateTimeOffset Expires);

    private readonly ConcurrentDictionary<string, Pending> _bySession = new(StringComparer.Ordinal);

    /// <summary>False when too many are waiting.</summary>
    public bool TryAdd(string portalSessionId, Guid user, PasskeyRegistrationStart start)
    {
        var now = timeProvider.GetUtcNow();
        foreach (var (key, entry) in _bySession)
        {
            if (entry.Expires <= now)
            {
                _bySession.TryRemove(key, out _);
            }
        }

        if (_bySession.Count >= MaxEntries && !_bySession.ContainsKey(portalSessionId))
        {
            return false;
        }

        _bySession[portalSessionId] = new Pending(user, start, now + Lifetime);
        return true;
    }

    /// <summary>Whether the session has a registration waiting for this person that still counts, leaving it there.</summary>
    public bool Has(string portalSessionId, Guid user) =>
        _bySession.TryGetValue(portalSessionId, out var entry) && entry.User == user && entry.Expires > timeProvider.GetUtcNow();

    /// <summary>The session's waiting registration for this person, removed whether or not it still counts.</summary>
    public PasskeyRegistrationStart? Take(string portalSessionId, Guid user) =>
        _bySession.TryRemove(portalSessionId, out var entry) && entry.User == user && entry.Expires > timeProvider.GetUtcNow() ? entry.Start : null;
}
