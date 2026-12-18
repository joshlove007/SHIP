using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// Refuses recovery profiles that name a group the directory doesn't have: recovery refuses everyone such a profile (or one
/// listed before it) would decide on, so a typo would quietly switch recovery off for them.
/// </summary>
public sealed class RecoveryProfileGroupCheck(IRecoveryDirectory directory) : ISettingsCheck
{
    public async Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is not RecoveryPolicy policy)
        {
            return [];
        }

        var errors = new List<SettingFieldError>();
        var found = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < policy.Profiles.Count; index++)
        {
            if (policy.Profiles[index] is not { } profile)
            {
                continue;
            }

            foreach (var group in profile.Groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()))
            {
                if (!found.TryGetValue(group, out var sid))
                {
                    sid = await directory.FindGroupSidAsync(group, cancellationToken);
                    found[group] = sid;
                }

                if (sid is null)
                {
                    errors.Add(new SettingFieldError(
                        $"{nameof(RecoveryPolicy.Profiles)}[{index}].{nameof(RecoveryProfile.Groups)}",
                        $"There's no group '{group}' in the directory. Check the name, or remove it."));
                }
            }
        }

        return errors;
    }
}
