namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// Hourly budgets for the helpdesk: actions and caller checks per helpdesk user, and mails per target account (so the helpdesk
/// can't flood someone's mailbox). Kept in memory; a full table of live entries refuses (fail closed).
/// </summary>
public sealed class HelpdeskThrottle(TimeProvider timeProvider)
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    /// <summary>Codes and links one account may be sent per hour by the helpdesk, whoever sends them.</summary>
    public const int MailsPerAccount = 5;

    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _used = new(StringComparer.Ordinal);

    public static string ActionsKey(string helpdeskSid) => "actions:" + helpdeskSid.ToUpperInvariant();

    public static string ChecksKey(string helpdeskSid) => "checks:" + helpdeskSid.ToUpperInvariant();

    public static string MailKey(string targetSid) => "mail:" + targetSid.ToUpperInvariant();

    /// <summary>Takes one from every budget, or none of them (and returns false) when any is used up.</summary>
    public bool TryTake(params (string Key, int Limit)[] budgets)
    {
        ArgumentNullException.ThrowIfNull(budgets);
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            var fresh = 0;
            foreach (var (key, limit) in budgets)
            {
                if (!_used.TryGetValue(key, out var times))
                {
                    fresh++;
                    if (limit < 1)
                    {
                        return false;
                    }

                    continue;
                }

                Expire(times, now);
                if (times.Count >= limit)
                {
                    return false;
                }
            }

            if (_used.Count + fresh > MaxTracked && !PruneExpired(now, fresh))
            {
                return false;
            }

            foreach (var (key, _) in budgets)
            {
                if (!_used.TryGetValue(key, out var times))
                {
                    _used[key] = times = new Queue<DateTimeOffset>();
                }

                times.Enqueue(now);
            }

            return true;
        }
    }

    private static void Expire(Queue<DateTimeOffset> times, DateTimeOffset now)
    {
        while (times.TryPeek(out var oldest) && oldest + Window <= now)
        {
            times.Dequeue();
        }
    }

    /// <returns>True if room was made for <paramref name="needed"/> new entries.</returns>
    private bool PruneExpired(DateTimeOffset now, int needed)
    {
        foreach (var (key, times) in _used.ToList())
        {
            Expire(times, now);
            if (times.Count == 0)
            {
                _used.Remove(key);
            }
        }

        return _used.Count + needed <= MaxTracked;
    }
}
