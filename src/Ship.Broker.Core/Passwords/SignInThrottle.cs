namespace Ship.Broker.Core.Passwords;

/// <summary>
/// Slows down password guessing through SHIP: an account gets <see cref="MaxAttempts"/> unsuccessful sign-ins per
/// <see cref="Window"/>; after that, attempts are refused without asking the directory. This is on top of the domain's
/// own lockout policy, which many small domains don't have.
/// </summary>
/// <remarks>
/// Counters are kept per existing account (by SID), so the table can't be flooded with made-up usernames. Attempts are
/// reserved before the password is checked, so concurrent requests can't share the same remaining budget. A live
/// counter is never evicted; if the table is full of live counters, new attempts are refused (fail closed).
/// </remarks>
public sealed class SignInThrottle(TimeProvider timeProvider)
{
    public const int MaxAttempts = 10;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    internal const int MaxTracked = 100_000;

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

            if (_attempts.Count >= MaxTracked && !PruneExpired(now))
            {
                return false;
            }

            _attempts[key] = (1, now);
            return true;
        }
    }

    /// <summary>Whether <paramref name="key"/> has an attempt left, without taking one.</summary>
    public bool HasAttemptLeft(string key)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            return !_attempts.TryGetValue(key, out var entry) || entry.Start + Window <= now || entry.Count < MaxAttempts;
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

    /// <returns>True if room was made.</returns>
    private bool PruneExpired(DateTimeOffset now)
    {
        foreach (var stale in _attempts.Where(entry => entry.Value.Start + Window <= now).Select(entry => entry.Key).ToList())
        {
            _attempts.Remove(stale);
        }

        return _attempts.Count < MaxTracked;
    }
}
