using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// Checks object templates against the directory before they're saved: the default OU and groups must exist (as the admin
/// saving them sees it), and every value must fit its attribute in the schema. The same checks run again whenever a
/// template is used, since the directory can change after it was saved.
/// </summary>
public sealed class AdminTemplatesCheck(AdminTemplates templates) : ISettingsCheck
{
    public async Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        // In direct LDAP mode nothing is created, so there's no directory to check templates against; their own rules still apply.
        if (change.Policy is not AdminTemplatesPolicy policy || !templates.IsAvailable)
        {
            return [];
        }

        var errors = new List<SettingFieldError>();
        for (var index = 0; index < policy.Templates.Count; index++)
        {
            if (policy.Templates[index] is not { } template)
            {
                continue;
            }

            var resolved = await templates.ResolveAsync(change.Admin.Account, template, log: false, cancellationToken);
            errors.AddRange(resolved.Problems
                .GroupBy(problem => problem.Setting)
                .Select(group => new SettingFieldError(
                    SettingValues.Path($"{nameof(AdminTemplatesPolicy.Templates)}[{index}]", group.Key), string.Join(" ", group.Select(problem => problem.Message)))));
        }

        return errors;
    }
}
