using Ship.Broker.Core.History;
using Ship.Channel;

namespace Ship.Broker.Core.Reports;

/// <summary>
/// Turns SHIP's own events into the usage report: per UTC day, successful sign-ins (with a password, with Microsoft, or
/// finished with a code or a recovery code), refused sign-ins, passwords reset through Forgot password, accounts people
/// created, and recovery and sign-in methods set up. Every day of the range has a row, empty ones too.
/// </summary>
public static class UsageTally
{
    public static IReadOnlyList<int> SignIns { get; } = [1001, 1101, 1201, 1209];

    public static IReadOnlyList<int> FailedSignIns { get; } = [1002];

    public static IReadOnlyList<int> Recoveries { get; } = [6006];

    public static IReadOnlyList<int> Registrations { get; } = [4001];

    /// <summary>Authenticator apps (in My profile or while signing in), security questions, a confirmed recovery email or push channel.</summary>
    public static IReadOnlyList<int> MethodsSetUp { get; } = [1203, 1211, 6104, 5104, 6403];

    /// <summary>The event IDs the report reads, as ranges of one.</summary>
    public static IReadOnlyList<(int First, int Last)> Ranges { get; } =
        [.. SignIns.Concat(FailedSignIns).Concat(Recoveries).Concat(Registrations).Concat(MethodsSetUp).Order().Select(id => (id, id))];

    /// <summary>Counts <paramref name="events"/> per day from <paramref name="firstDay"/>, for <paramref name="days"/> days, newest day first.</summary>
    public static AdminUsageReport Count(IEnumerable<(DateTimeOffset Time, int EventId)> events, DateOnly firstDay, int days, bool truncated)
    {
        ArgumentNullException.ThrowIfNull(events);
        var rows = new Dictionary<DateOnly, int[]>();
        for (var i = 0; i < days; i++)
        {
            rows[firstDay.AddDays(i)] = new int[5];
        }

        foreach (var (time, id) in events)
        {
            if (!rows.TryGetValue(DateOnly.FromDateTime(time.UtcDateTime), out var counts))
            {
                continue;
            }

            var column = SignIns.Contains(id) ? 0 : FailedSignIns.Contains(id) ? 1 : Recoveries.Contains(id) ? 2 : Registrations.Contains(id) ? 3 : MethodsSetUp.Contains(id) ? 4 : -1;
            if (column >= 0)
            {
                counts[column]++;
            }
        }

        var list = rows.OrderByDescending(pair => pair.Key).Select(pair => new AdminUsageDay(pair.Key, pair.Value[0], pair.Value[1], pair.Value[2], pair.Value[3], pair.Value[4])).ToList();
        var total = new AdminUsageDay(firstDay, list.Sum(row => row.SignIns), list.Sum(row => row.FailedSignIns), list.Sum(row => row.Recoveries),
            list.Sum(row => row.Registrations), list.Sum(row => row.MethodsSetUp));
        return new AdminUsageReport(days, list, total, truncated);
    }

    /// <summary>The events of an activity search, for <see cref="Count"/>.</summary>
    public static IEnumerable<(DateTimeOffset Time, int EventId)> Of(ActivityLog.Found found)
    {
        ArgumentNullException.ThrowIfNull(found);
        return found.Matches.Select(item => (item.Time, item.EventId));
    }
}
