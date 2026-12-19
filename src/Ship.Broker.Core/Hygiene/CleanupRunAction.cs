using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// "Run now" on the Stale account cleanup settings: starts a scheduled run in the background, with the saved settings and
/// every rule of a scheduled one (it never deletes, and only reports unless the settings say otherwise). How it went is in its
/// report and the event log (event 7643).
/// </summary>
public sealed partial class CleanupRunAction(
    CleanupWorker worker, CleanupRuns runs, IAdminObjectDirectory objects, IOptionsMonitor<CleanupPolicy> policy, ILogger<CleanupRunAction> logger) : ISettingsAction
{
    public const string Key = "run-cleanup";

    public string Section => CleanupPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Run now", "Runs the scheduled cleanup now, in the background, with the saved settings. Its report appears on the Stale accounts page.");

    public Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        string? refusal = policy.CurrentOrNull() is not { } current ? "The Stale account cleanup settings can't be used. Fix them first."
            : !current.ScheduleEnabled ? "Turn on Run on a schedule and save first."
            : !objects.IsAvailable ? "Scheduled cleanup needs the SHIP broker on a domain controller."
            : runs.IsRunning ? "A run is going on right now. Its report appears on the Stale accounts page when it's done."
            : !worker.RequestRun() ? "The broker's background work isn't running, so nothing can run. Restart the broker service."
            : null;
        LogAsked(logger, admin.Account.SamAccountName, refusal ?? "started");
        return Task.FromResult(refusal is null
            ? new SettingsActionResult(true, "Running now. Its report appears on the Stale accounts page when it's done (event 7643 in the broker's event log).")
            : new SettingsActionResult(false, refusal));
    }

    [LoggerMessage(EventId = 7655, Level = LogLevel.Information, Message = "Admin {Admin} asked for a stale account cleanup run now: {Outcome}.")]
    private static partial void LogAsked(ILogger logger, string admin, string outcome);
}
