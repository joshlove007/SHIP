using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Queries;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>The bulk actions the stale accounts page and cleanup reports may offer an admin, from the sections that decide them.</summary>
public sealed partial class StaleActions(
    AdminGate gate,
    AdminObjects objects,
    IAdminLifecycleDirectory lifecycle,
    IOptionsMonitor<QueriesPolicy> queriesPolicy,
    IOptionsMonitor<AdminLifecyclePolicy> lifecyclePolicy,
    ILogger<StaleActions> logger)
{
    /// <summary>
    /// What the page may offer: the bulk actions as Queries allows them, a note only when description may be set in bulk, and
    /// deleting only when Delete is allowed and the AD Recycle Bin is on. Other sections that can't be used offer nothing.
    /// </summary>
    public async Task<AdminStaleActions> ForAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        if (queriesPolicy.CurrentOrNull() is not { Enabled: true } bulkPolicy)
        {
            return new AdminStaleActions(new AdminBulkOptions(false, 0, [], false), false, false, "Bulk actions are turned off (Settings, Queries and bulk actions).");
        }

        var admins = gate.Policy;
        var note = bulkPolicy.AllowBulkActions && admins.AllowAttributeEditing && QueriesPolicy.MayBulkSet("description") &&
                   bulkPolicy.BulkAttributeNames.Contains("description", StringComparer.OrdinalIgnoreCase) &&
                   !objects.Rules.NeverRead.Contains("description") && !admins.ReadOnly.Contains("description");
        var options = new AdminBulkOptions(bulkPolicy.AllowBulkActions, bulkPolicy.MaxBulkObjects, [], false);
        string? why = null;
        if (lifecyclePolicy.CurrentOrNull() is not { AllowDelete: true })
        {
            why = "Deleting objects is turned off in Settings.";
        }
        else
        {
            bool? recycleBin;
            try
            {
                recycleBin = await lifecycle.IsRecycleBinEnabledAsync(admin.Account, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogRecycleBinUnknown(logger, ex, admin.Account.SamAccountName);
                recycleBin = null;
            }

            why = recycleBin switch
            {
                true => null,
                false => "Deleting from here needs the AD Recycle Bin, so a mistake can be undone. It's off in this forest.",
                null => "SHIP couldn't tell whether the AD Recycle Bin is on, so it doesn't offer deleting from here.",
            };
        }

        return new AdminStaleActions(options, note, bulkPolicy.AllowBulkActions && why is null, why);
    }


    [LoggerMessage(EventId = 7658, Level = LogLevel.Warning, Message = "Stale accounts: whether the AD Recycle Bin is on couldn't be read for {Admin}, so deleting isn't offered.")]
    private static partial void LogRecycleBinUnknown(ILogger logger, Exception exception, string admin);
}