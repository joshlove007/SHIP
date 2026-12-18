namespace Ship.Broker.Core;

/// <summary>
/// Slows down password guessing through SHIP: an account gets <see cref="MaxAttempts"/> unsuccessful sign-ins per
/// <see cref="Window"/>; after that, attempts are refused without asking the directory. This is on top of the domain's
/// own lockout policy, which many small domains don't have.
/// </summary>
/// <remarks>
/// Attempts are reserved before the password is checked, so concurrent requests can't all slip through on the same
/// remaining budget. A successful sign-in clears the account's count.
/// </remarks>
public sealed class SignInThrottle(TimeProvider timeProvider)
{
    public const int MaxAttempts = 10;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private const int MaxTracked = 10_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (int Count, DateTimeOffset Start)> _attempts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Takes one attempt from <paramref name="key"/>'s budget, or returns false when none is left.</summary>
    public bool TryReserveAttempt(string key)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (_attempts.TryGetValue(key, out var entry) && entry.Start + Window > now)
            {
                if (entry.Count >= MaxAttempts)
                {
                    return false;
                }

                _attempts[key] = (entry.Count + 1, entry.Start);
                return true;
            }

            MakeRoom(now);
            _attempts[key] = (1, now);
            return true;
        }
    }

    /// <summary>Clears the count after a successful sign-in.</summary>
    public void Reset(string key)
    {
        lock (_gate)
        {
            _attempts.Remove(key);
        }
    }

    private void MakeRoom(DateTimeOffset now)
    {
        if (_attempts.Count < MaxTracked)
        {
            return;
        }

        foreach (var stale in _attempts.Where(entry => entry.Value.Start + Window <= now).Select(entry => entry.Key).ToList())
        {
            _attempts.Remove(stale);
        }

        if (_attempts.Count >= MaxTracked)
        {
            _attempts.Remove(_attempts.MinBy(entry => entry.Value.Start).Key);
        }
    }
}
