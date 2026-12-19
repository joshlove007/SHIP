using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// Refuses cleanup settings that name groups or OUs the directory doesn't have: a missing excluded group stops every list
/// and run (rather than touching its members), so a typo would quietly switch cleanup off; an OU to act in or move to that
/// isn't there would do the same.
/// </summary>
public sealed class CleanupSettingsCheck(ICleanupDirectory directory, IAdminObjectDirectory objects) : ISettingsCheck
{
    public async Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is not CleanupPolicy policy || !objects.IsAvailable)
        {
            return [];
        }

        var errors = new List<SettingFieldError>();
        foreach (var group in policy.ExcludedGroups)
        {
            var (found, _) = await StaleScanner.ResolveGroupsAsync([group], (filter, max) => directory.SearchAsync([], filter, ["objectSid", "sAMAccountName"], max, cancellationToken));
            if (found is null)
            {
                errors.Add(new SettingFieldError(nameof(CleanupPolicy.ExcludeGroups), $"There's no group '{group}' in the directory (or more than one, or more than {StaleScanner.MaxNestedGroups} groups nested in it). Check the name, or remove it."));
            }
        }

        foreach (var (name, ous, kind) in new[]
                 {
                     (nameof(CleanupPolicy.ExcludeOus), policy.ExcludedOus, "(|(objectCategory=organizationalUnit)(objectCategory=container))"),
                     (nameof(CleanupPolicy.Ous), policy.ActOus, "(|(objectCategory=organizationalUnit)(objectCategory=container))"),
                     (nameof(CleanupPolicy.MoveTo), (IReadOnlyList<string>)(string.IsNullOrWhiteSpace(policy.MoveTo) ? [] : [policy.MoveTo.Trim()]), "(objectCategory=organizationalUnit)"),
                 })
        {
            foreach (var ou in ous)
            {
                var found = await directory.SearchAsync([], $"(&{kind}(distinguishedName={LdapFilter.Escape(ou)}))", ["objectGUID"], 2, cancellationToken);
                if (!found.Entries.Any(entry => AdminDirectoryText.SameDn(entry.DistinguishedName, ou)))
                {
                    errors.Add(new SettingFieldError(name, $"There's no OU '{ou}' in the directory. Check the name, or remove it."));
                }
            }
        }

        return errors;
    }
}
