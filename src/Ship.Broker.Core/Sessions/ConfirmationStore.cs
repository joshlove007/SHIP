using System.Collections.Concurrent;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// When each signed-in session last confirmed it's them in SHIP's dialog (a code from their authenticator app, a recovery
/// code, or their password). Kept by the broker, never by the portal or in the ticket. In memory: after a restart people are
/// asked again.
/// </summary>
public sealed class ConfirmationStore(TimeProvider timeProvider)
{
    private readonly ConcurrentDictionary<(string Sid, string PortalSession), DateTimeOffset> _confirmed = new();

    public void Record(string sid, string portalSessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        var now = timeProvider.GetUtcNow();
        // Nothing outlives its session, so what's older than a session can go.
        foreach (var stale in _confirmed.Where(entry => now - entry.Value > SessionTicketService.Lifetime).Select(entry => entry.Key).ToList())
        {
            _confirmed.TryRemove(stale, out _);
        }

        _confirmed[(sid, portalSessionId ?? string.Empty)] = now;
    }

    /// <summary>When this session last confirmed; null when it didn't, or did before <paramref name="issuedAt"/> (another sign-in).</summary>
    public DateTimeOffset? LastFor(string sid, string portalSessionId, DateTimeOffset issuedAt) =>
        _confirmed.TryGetValue((sid, portalSessionId ?? string.Empty), out var at) && at >= issuedAt ? at : null;
}
