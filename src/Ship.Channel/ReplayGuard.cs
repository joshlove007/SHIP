using System.Collections.Concurrent;

namespace Ship.Channel;

/// <summary>
/// Rejects requests that are stale, too long-lived, from too far in the future, or already seen. The broker runs every
/// request through this before acting, so a captured request can't be replayed later.
/// </summary>
public sealed class ReplayGuard(TimeProvider timeProvider)
{
    public static readonly TimeSpan AllowedClockSkew = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan MaxRequestLifetime = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<Guid, DateTimeOffset> _seen = new();
    private DateTimeOffset _nextPrune = DateTimeOffset.MinValue;

    public bool TryAccept(BrokerRequest request, out string? reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        var now = timeProvider.GetUtcNow();
        Prune(now);

        if (request.Id == Guid.Empty)
        {
            reason = "Request has no id.";
            return false;
        }

        if (request.ExpiresAt <= request.IssuedAt || request.ExpiresAt - request.IssuedAt > MaxRequestLifetime)
        {
            reason = "Request lifetime is invalid.";
            return false;
        }

        if (request.IssuedAt > now + AllowedClockSkew)
        {
            reason = "Request was issued in the future. Check the clocks on the portal and the domain controller.";
            return false;
        }

        if (request.ExpiresAt + AllowedClockSkew <= now)
        {
            reason = "Request has expired.";
            return false;
        }

        // Remember the id until it could no longer pass the expiry check above.
        if (!_seen.TryAdd(request.Id, request.ExpiresAt + AllowedClockSkew))
        {
            reason = "Request was already processed.";
            return false;
        }

        reason = null;
        return true;
    }

    private void Prune(DateTimeOffset now)
    {
        if (now < _nextPrune)
        {
            return;
        }

        _nextPrune = now + TimeSpan.FromMinutes(1);
        foreach (var (id, keepUntil) in _seen)
        {
            if (keepUntil <= now)
            {
                _seen.TryRemove(id, out _);
            }
        }
    }
}
