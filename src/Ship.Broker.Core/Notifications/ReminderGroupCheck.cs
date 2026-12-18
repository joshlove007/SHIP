using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Refuses reminder groups the directory doesn't have: reminders stop for everyone while a group can't be found, so a typo
/// would quietly switch them off.
/// </summary>
public sealed class ReminderGroupCheck(INotificationDirectory directory) : ISettingsCheck
{
    public async Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is not NotificationsPolicy policy)
        {
            return [];
        }

        var errors = new List<SettingFieldError>();
        foreach (var group in policy.ReminderGroups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (await directory.FindGroupSidAsync(group, cancellationToken) is null)
            {
                errors.Add(new SettingFieldError(nameof(NotificationsPolicy.ReminderGroups), $"There's no group '{group}' in the directory. Check the name, or remove it."));
            }
        }

        return errors;
    }
}
