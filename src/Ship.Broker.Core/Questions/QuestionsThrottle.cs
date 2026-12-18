namespace Ship.Broker.Core.Questions;

/// <summary>
/// Wrong security answers per account during recovery, separate from sign-in and from the code budget: after
/// <see cref="SecurityQuestionsPolicy.MaxWrongAnswers"/> wrong tries (counted over one lockout duration), answers are refused
/// for <see cref="SecurityQuestionsPolicy.LockoutDuration"/>, right or wrong.
/// </summary>
/// <remarks>
/// Counters are kept only for existing accounts (by SID), so made-up usernames can't fill the table. If it is full of live
/// counters anyway, answers are refused (fail closed).
/// </remarks>
public sealed class QuestionsThrottle(TimeProvider timeProvider)
{
    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>False while the account is paused after too many wrong answers.</summary>
    public bool IsAllowed(string sid)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            return !_entries.TryGetValue(sid, out var entry) || entry.LockedUntil is not { } until || until <= now;
        }
    }

    /// <summary>Counts a wrong try. True when this one started a pause (so the owner can be told, once).</summary>
    public bool RecordFailure(string sid, int maxWrongAnswers, TimeSpan lockout)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_entries.TryGetValue(sid, out var entry) || (entry.LockedUntil is { } until ? until <= now : entry.WindowStart + lockout <= now))
            {
                if (!_entries.ContainsKey(sid) && _entries.Count >= MaxTracked && !Prune(now, lockout))
                {
                    return false;
                }

                entry = new Entry(0, now, null);
            }

            var count = entry.Count + 1;
            if (count >= maxWrongAnswers && entry.LockedUntil is null)
            {
                _entries[sid] = new Entry(count, entry.WindowStart, now + lockout);
                return true;
            }

            _entries[sid] = entry with { Count = count };
            return false;
        }
    }

    /// <summary>Forgets the count after correct answers.</summary>
    public void Reset(string sid)
    {
        lock (_gate)
        {
            _entries.Remove(sid);
        }
    }

    /// <returns>True if room was made.</returns>
    private bool Prune(DateTimeOffset now, TimeSpan lockout)
    {
        foreach (var stale in _entries.Where(pair => pair.Value.LockedUntil is { } until ? until <= now : pair.Value.WindowStart + lockout <= now).Select(pair => pair.Key).ToList())
        {
            _entries.Remove(stale);
        }

        return _entries.Count < MaxTracked;
    }

    private sealed record Entry(int Count, DateTimeOffset WindowStart, DateTimeOffset? LockedUntil);
}
