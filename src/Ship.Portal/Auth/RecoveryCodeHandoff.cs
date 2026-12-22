using System.Collections.Concurrent;

namespace Ship.Portal.Auth;

/// <summary>
/// Recovery codes of an authenticator set up while signing in, held for a few minutes for the portal session they belong to.
/// The page that shows them (<see cref="SecondFactorSignIn.RecoveryCodesPath"/>) only looks (a GET changes nothing, Dock
/// §12.3), so a load the person didn't see, such as a host pointing its frame there, can't use them up; they go when the
/// person confirms with "I've saved them" (a form post) or after a few minutes.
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

    /// <summary>The codes held for the session, without letting go of them; null when there are none or they expired.</summary>
    public IReadOnlyList<string>? Peek(string? portalSessionId) =>
        portalSessionId is not null && _held.TryGetValue(portalSessionId, out var entry) && entry.ExpiresAt > timeProvider.GetUtcNow() ? entry.Codes : null;

    /// <summary>Lets go of the session's codes once the person has saved them.</summary>
    public void Release(string? portalSessionId)
    {
        if (portalSessionId is not null)
        {
            _held.TryRemove(portalSessionId, out _);
        }
    }
}
