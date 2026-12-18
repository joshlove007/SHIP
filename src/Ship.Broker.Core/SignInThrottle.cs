namespace Ship.Broker.Core;

/// <summary>
/// Slows down password guessing through SHIP: after <see cref="MaxFailures"/> wrong passwords for one account within
/// <see cref="Window"/>, further attempts for it are refused without asking the directory. This is on top of the
/// domain's own lockout policy, which many small domains don't have.
/// </summary>
public sealed class SignInThrottle(TimeProvider timeProvider)
{
    public const int MaxFailures = 10;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private const int MaxTracked = 10_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (int Count, DateTimeOffset Start)> _failures = new(StringComparer.OrdinalIgnoreCase);

    public bool IsThrottled(string key)
    {
        lock (_gate)
        {
            return _failures.TryGetValue(key, out var entry) && entry.Count >= MaxFailures && entry.Start + Window > timeProvider.GetUtcNow();
        }
    }

    public void RecordFailure(string key)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (_failures.Count >= MaxTracked)
            {
                foreach (var stale in _failures.Where(entry => entry.Value.Start + Window <= now).Select(entry => entry.Key).ToList())
                {
                    _failures.Remove(stale);
                }

                if (_failures.Count >= MaxTracked)
                {
                    _failures.Remove(_failures.MinBy(entry => entry.Value.Start).Key);
                }
            }

            _failures[key] = _failures.TryGetValue(key, out var entry) && entry.Start + Window > now
                ? (entry.Count + 1, entry.Start)
                : (1, now);
        }
    }

    public void Reset(string key)
    {
        lock (_gate)
        {
            _failures.Remove(key);
        }
    }
}
