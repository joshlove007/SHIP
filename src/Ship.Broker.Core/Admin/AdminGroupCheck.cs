using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Keeps admins from locking themselves out: the admin group decides who may open Settings, so a new group must include the
/// admin saving it, and it can't be removed here (turning the console off is done in policy.json on the DC).
/// </summary>
public sealed class AdminGroupCheck(IAdminDirectory directory, Recovery.IRecoveryDirectory groups) : ISettingsCheck
{
    public async Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is not AdminPolicy policy)
        {
            return [];
        }

        if (!policy.ConsoleEnabled)
        {
            return [new SettingFieldError(nameof(AdminPolicy.Group),
                "Settings and the directory admin console need an admin group. To turn them off, remove the group from policy.json on the domain controller.")];
        }

        // Only a changed group is checked, so an install that already has a broad one can still save its other settings.
        var group = policy.Group!.Trim();
        if ((change.Previous as AdminPolicy)?.Group?.Trim() is not { } before || !string.Equals(before, group, StringComparison.OrdinalIgnoreCase))
        {
            if (await groups.FindGroupSidAsync(group, cancellationToken) is { } sid && BroadGroups.IsBroad(sid))
            {
                return [new SettingFieldError(nameof(AdminPolicy.Group), BroadGroups.Refusal)];
            }
        }

        return await directory.IsMemberOfGroupAsync(change.Admin.Account, group, cancellationToken)
            ? []
            : [new SettingFieldError(nameof(AdminPolicy.Group),
                "You aren't a member of this group, so saving it would lock you out of Settings. Choose a group you're in.")];
    }
}
