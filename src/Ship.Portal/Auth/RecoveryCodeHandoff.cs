using System.Collections.Concurrent;

namespace Ship.Portal.Auth;

/// <summary>
/// Recovery codes of an authenticator set up while signing in, held for a few minutes until the page that shows them
/// (<see cref="SecondFactorSignIn.RecoveryCodesPath"/>) takes them, once, for the portal session they belong to.
/// </summary>
internal sealed class RecoveryCodeHandoff(TimeProvider timeProvider)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private const int MaxHeld = 1000;

    private readonly ConcurrentDictionary<string, (IReadOnlyList<string> Codes, DateTimeOffset ExpiresAt)> _held = new(StringComparer.Ordinal);

    public void Hold(string portalSessionId, IReadOnlyList<string> codes)
    {
        var now = timeProvider.GetUtcNow();
        if (_held.Count >= MaxHeld)
        {
            foreach (var (key, entry) in _held)
            {
                if (entry.ExpiresAt <= now)
                {
                    _held.TryRemove(key, out _);
                }
            }
        }

        _held[portalSessionId] = (codes, now + Lifetime);
    }

    public IReadOnlyList<string>? Take(string? portalSessionId) =>
        portalSessionId is not null && _held.TryRemove(portalSessionId, out var entry) && entry.ExpiresAt > timeProvider.GetUtcNow() ? entry.Codes : null;
}
