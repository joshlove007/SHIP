using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// The bulk plans previews created, kept in memory until they're applied, stopped or expire. A plan belongs to the admin who
/// previewed it, so applying always follows a preview of the same action by the same admin. Every plan ends with one summary
/// event (7364): applied, stopped, replaced by a newer preview, expired (noticed on the next bulk request), or still open when
/// the broker stops.
/// </summary>
internal sealed partial class BulkPlans(TimeProvider timeProvider, ILogger<BulkPlans> logger) : IDisposable
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    /// <summary>Plans one admin may have open; a new preview ends the oldest.</summary>
    public const int MaxPerAdmin = 3;

    /// <summary>Plans the broker keeps at once, so previews can't fill its memory.</summary>
    public const int MaxPlans = 100;

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, BulkPlan> _plans = [];

    /// <summary>Keeps a new plan; null when the broker already holds <see cref="MaxPlans"/>.</summary>
    public BulkPlan? Start(AdminSession admin, BulkRequest request, string description, IReadOnlyDictionary<Guid, string> changes, int noChange, int skipped,
        IReadOnlyDictionary<Guid, string>? expected = null)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var now = timeProvider.GetUtcNow();
        var ended = new List<(BulkPlan Plan, string How)>();
        BulkPlan? plan = null;
        lock (_gate)
        {
            ended.AddRange(RemoveExpired(now));
            var mine = _plans.Values.Where(open => SameAdmin(open, admin) && !open.IsApplying).OrderBy(open => open.Created).ToList();
            foreach (var replaced in mine.Take(Math.Max(0, mine.Count - (MaxPerAdmin - 1))))
            {
                // One that started being applied meanwhile stays.
                if (replaced.TryCloseIfIdle())
                {
                    _plans.Remove(replaced.Id);
                    ended.Add((replaced, "was replaced by a newer preview"));
                }
            }

            if (_plans.Count < MaxPlans)
            {
                plan = new BulkPlan(Guid.NewGuid(), admin.Account.Sid, admin.Account.SamAccountName, request, description, changes, noChange, skipped, now, now + Lifetime, expected);
                _plans[plan.Id] = plan;
            }
        }

        foreach (var (old, how) in ended)
        {
            LogSummary(old, how);
        }

        return plan;
    }

    /// <summary>The admin's plan, while it's open.</summary>
    public BulkPlan? Find(Guid id, AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var now = timeProvider.GetUtcNow();
        List<(BulkPlan Plan, string How)> ended;
        BulkPlan? found;
        lock (_gate)
        {
            ended = RemoveExpired(now);
            found = _plans.TryGetValue(id, out var plan) && SameAdmin(plan, admin) && plan.Expires > now ? plan : null;
        }

        foreach (var (old, how) in ended)
        {
            LogSummary(old, how);
        }

        return found;
    }

    /// <summary>Closes a plan and writes its summary event (only once, whoever closes it).</summary>
    public AdminBulkSummary End(BulkPlan plan, string how)
    {
        ArgumentNullException.ThrowIfNull(plan);
        lock (_gate)
        {
            _plans.Remove(plan.Id);
        }

        return plan.Close() ? LogSummary(plan, how) : plan.Summary();
    }

    /// <summary>Plans still open when the broker stops get their summary too.</summary>
    public void Dispose()
    {
        List<BulkPlan> open;
        lock (_gate)
        {
            open = [.. _plans.Values];
            _plans.Clear();
        }

        foreach (var plan in open.Where(plan => plan.Close()))
        {
            LogSummary(plan, "was still open when the broker stopped");
        }
    }

    // Plans being applied right now are left alone; the next request after that sees them.
    private List<(BulkPlan Plan, string How)> RemoveExpired(DateTimeOffset now)
    {
        var expired = _plans.Values.Where(open => open.Expires <= now && open.TryCloseIfIdle()).ToList();
        foreach (var plan in expired)
        {
            _plans.Remove(plan.Id);
        }

        return [.. expired.Select(plan => (plan, "expired before it was applied"))];
    }

    private static bool SameAdmin(BulkPlan plan, AdminSession admin) => string.Equals(plan.AdminSid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase);

    private AdminBulkSummary LogSummary(BulkPlan plan, string how)
    {
        var summary = plan.Summary();
        LogEnded(logger, plan.Admin, plan.Description, plan.Id, how, summary.Done, summary.NoChange, summary.Skipped, summary.Failed, summary.NotRun);
        return summary;
    }

    [LoggerMessage(EventId = 7364, Level = LogLevel.Information,
        Message = "Admin {Admin}: bulk action \"{Action}\" (plan {Plan}) {How}: {Done} changed, {NoChange} already that way, {Skipped} skipped, {Failed} failed, {NotRun} not applied.")]
    private static partial void LogEnded(ILogger logger, string admin, string action, Guid plan, string how, int done, int noChange, int skipped, int failed, int notRun);
}
