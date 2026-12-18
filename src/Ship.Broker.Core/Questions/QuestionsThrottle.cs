namespace Ship.Broker.Core.Questions;

/// <summary>
/// Wrong security answers per account during recovery, separate from sign-in and from the code budget: after
/// <see cref="SecurityQuestionsPolicy.MaxWrongAnswers"/> wrong tries (counted over one lockout duration), answers are refused
/// for <see cref="SecurityQuestionsPolicy.LockoutDuration"/>, right or wrong.
/// </summary>
/// <remarks>
/// A try is reserved before the answers are checked and only given back when they were right, so requests sent at the
/// same time can't share what's left of the budget. Counters are kept only for existing accounts (by SID), so made-up
/// usernames can't fill the table. If it is full of live counters anyway, answers are refused (fail closed).
/// </remarks>
public sealed class QuestionsThrottle(TimeProvider timeProvider)
{
    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private long _generations;

    /// <summary>
    /// Takes one try from the account's budget; false while it is paused or the budget is used up. <paramref name="reservation"/>
    /// names the window the try came from, for <see cref="Release"/>.
    /// </summary>
    public bool TryReserve(string sid, int maxWrongAnswers, TimeSpan lockout, out long reservation)
    {
        var now = timeProvider.GetUtcNow();
        reservation = 0;
        lock (_gate)
        {
            if (!_entries.TryGetValue(sid, out var entry) || (entry.LockedUntil is { } until ? until <= now : entry.WindowStart + lockout <= now))
            {
                if (!_entries.ContainsKey(sid) && _entries.Count >= MaxTracked && !Prune(now, lockout))
                {
                    return false;
                }

                entry = new Entry(0, now, null, ++_generations);
            }

            if (entry.LockedUntil is not null || entry.Count >= maxWrongAnswers)
            {
                return false;
            }

            _entries[sid] = entry with { Count = entry.Count + 1 };
            reservation = entry.Generation;
            return true;
        }
    }

    /// <summary>The reserved try was wrong. True when it used up the budget and started a pause (so the owner can be told, once).</summary>
    public bool RecordFailure(string sid, int maxWrongAnswers, TimeSpan lockout)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_entries.TryGetValue(sid, out var entry) || entry.LockedUntil is not null || entry.Count < maxWrongAnswers)
            {
                return false;
            }

            _entries[sid] = entry with { LockedUntil = now + lockout };
            return true;
        }
    }

    /// <summary>
    /// Gives back a reserved try that was never checked (the broker was too busy), so it doesn't count as wrong. Only into
    /// the window it came from: once that window ended (or answers were reset), the tries counted now are other requests'.
    /// </summary>
    public void Release(string sid, long reservation)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(sid, out var entry) && entry.Generation == reservation && entry.LockedUntil is null && entry.Count > 0)
            {
                _entries[sid] = entry with { Count = entry.Count - 1 };
            }
        }
    }

    /// <summary>Forgets the count after correct answers (or new ones).</summary>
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

    private sealed record Entry(int Count, DateTimeOffset WindowStart, DateTimeOffset? LockedUntil, long Generation);
}
