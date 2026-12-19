using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// The import plans previews created, kept in memory until they're applied, stopped or expire, for the admin who previewed
/// them. Every plan ends with one summary event (7685): applied, stopped, replaced by a newer preview, expired, or still open
/// when the broker stops.
/// </summary>
internal sealed partial class ImportPlans(TimeProvider timeProvider, ILogger<ImportPlans> logger) : IDisposable
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    /// <summary>Plans one admin may have open; a new preview ends the oldest.</summary>
    public const int MaxPerAdmin = 2;

    /// <summary>Plans the broker keeps at once, so previews can't fill its memory.</summary>
    public const int MaxPlans = 20;

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, ImportPlan> _plans = [];

    /// <summary>Keeps a new plan; null when the broker already holds <see cref="MaxPlans"/>.</summary>
    public ImportPlan? Start(AdminSession admin, ImportOptions options, IEnumerable<(ImportWork Work, AdminImportRow Row)> changes, int noChange, int skipped)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var now = timeProvider.GetUtcNow();
        var ended = new List<(ImportPlan Plan, string How)>();
        ImportPlan? plan = null;
        lock (_gate)
        {
            ended.AddRange(RemoveExpired(now));
            var mine = _plans.Values.Where(open => SameAdmin(open, admin) && !open.IsApplying).OrderBy(open => open.Created).ToList();
            foreach (var replaced in mine.Take(Math.Max(0, mine.Count - (MaxPerAdmin - 1))))
            {
                if (replaced.TryCloseIfIdle())
                {
                    _plans.Remove(replaced.Id);
                    ended.Add((replaced, "was replaced by a newer preview"));
                }
            }

            if (_plans.Count < MaxPlans)
            {
                plan = new ImportPlan(Guid.NewGuid(), admin.Account.Sid, admin.Account.SamAccountName, options, changes, noChange, skipped, now, now + Lifetime);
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
    public ImportPlan? Find(Guid id, AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var now = timeProvider.GetUtcNow();
        List<(ImportPlan Plan, string How)> ended;
        ImportPlan? found;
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
    public AdminImportSummary End(ImportPlan plan, string how)
    {
        ArgumentNullException.ThrowIfNull(plan);
        lock (_gate)
        {
            _plans.Remove(plan.Id);
        }

        return plan.Close() ? LogSummary(plan, how) : plan.Summary();
    }

    public void Dispose()
    {
        List<ImportPlan> open;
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

    private List<(ImportPlan Plan, string How)> RemoveExpired(DateTimeOffset now)
    {
        var expired = _plans.Values.Where(open => open.Expires <= now && open.TryCloseIfIdle()).ToList();
        foreach (var plan in expired)
        {
            _plans.Remove(plan.Id);
        }

        return [.. expired.Select(plan => (plan, "expired before it was applied"))];
    }

    private static bool SameAdmin(ImportPlan plan, AdminSession admin) => string.Equals(plan.AdminSid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase);

    private AdminImportSummary LogSummary(ImportPlan plan, string how)
    {
        var summary = plan.Summary();
        LogEnded(logger, plan.Admin, plan.Description, plan.Id, how, summary.Done, summary.NoChange, summary.Skipped, summary.Failed, summary.NotRun);
        return summary;
    }

    [LoggerMessage(EventId = 7685, Level = LogLevel.Information,
        Message = "Admin {Admin}: import ({Action}, plan {Plan}) {How}: {Done} rows done, {NoChange} already that way, {Skipped} skipped, {Failed} failed, {NotRun} not applied.")]
    private static partial void LogEnded(ILogger logger, string admin, string action, Guid plan, string how, int done, int noChange, int skipped, int failed, int notRun);
}
