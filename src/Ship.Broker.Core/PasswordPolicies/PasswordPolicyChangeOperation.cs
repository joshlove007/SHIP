using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// <see cref="PasswordPolicyOperations.Change"/>: changes a fine-grained password policy's precedence, description and
/// settings as the admin (S4U), in one LDAP modify. Only what the admin changed is written, and only if it's still what they
/// saw: each value is changed by deleting the exact value read and adding the new one, which Active Directory refuses if it
/// changed in between. Then the policy is read again and every check runs again before trying once more (up to three
/// times); settings someone else changed that the admin didn't touch are kept. The result is checked against Active
/// Directory's rules as a whole (for example a minimum age below a maximum age someone else just set), and a new maximum age
/// or precedence that would make the admin's own password expire at once is refused (<see cref="PasswordPolicySelfGuard"/>).
/// </summary>
public sealed class PasswordPolicyChangeOperation(PasswordSettingsObjects policies, PasswordPolicySelfGuard selfGuard) : IDirectoryWriteOperation
{
    private const string Action = "change";
    private const int MaxAttempts = 3;

    public string Name => PasswordPolicyOperations.Change;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordSettingsChangeRequest>(request, out var input) || AdminTarget.Parse(input.Target)?.ObjectGuid is not { } id ||
            input.Seen?.Settings is null || input.Wanted?.Settings is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await policies.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (policies.Objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        var changed = PasswordSettingsText.Stored(input.Wanted).Keys.Where(name => !PasswordSettingsText.Same(input.Seen, input.Wanted, name)).ToList();
        for (var attempt = 1; ; attempt++)
        {
            // Every check runs on what's in the directory now, on every attempt.
            if (await policies.ReadAsync(admin.Account, id, cancellationToken) is not { } pso)
            {
                return policies.Refuse(request, admin, Action, id.ToString("D"), AdminErrorCodes.NotFound,
                    "That password policy doesn't exist anymore, or you can't see it.", "no such password policy, or not visible to the admin");
            }

            if (policies.CheckChange(request, admin, Action, pso.Label) is { } refused)
            {
                return refused;
            }

            if (pso.Values is not { } current)
            {
                return policies.Refuse(request, admin, Action, pso.Label, AdminErrorCodes.NotEditable,
                    "You can't read every setting of this policy, so it can't be changed here.", "not every setting could be read");
            }

            if (changed.Count == 0)
            {
                return BrokerResponse.Ok(request.Id, await policies.DetailsAsync(admin.Account, pso, cancellationToken));
            }

            if (changed.FirstOrDefault(name => !PasswordSettingsText.Same(current, input.Seen, name)) is { } moved)
            {
                return policies.Refuse(request, admin, Action, pso.Label, AdminErrorCodes.ChangedMeanwhile,
                    "Someone changed this policy since you opened it. Reload it and make your change again.", $"{PasswordSettingsText.Describe(moved)} changed meanwhile");
            }

            var merged = Merge(current, input.Seen, input.Wanted);
            // A description someone wrote elsewhere (on several lines, say) doesn't stop a change to the settings.
            var problems = PasswordSettingsRules.Check(merged)
                .Where(problem => problem.Key != PasswordSettingsRules.Description || changed.Contains(PasswordSettingsText.Description))
                .ToList();
            if (problems.Count > 0)
            {
                return policies.Refuse(request, admin, Action, pso.Label, PasswordPolicyErrorCodes.InvalidSettings, string.Join(" ", problems.Select(problem => problem.Value).Distinct()),
                    "the settings break Active Directory's rules: " + string.Join(", ", problems.Select(problem => problem.Key).Distinct()));
            }

            if (policies.CheckAttributes(request, admin, Action, pso.Label, changed) is { } blocked)
            {
                return blocked;
            }

            var (_, reachesProtected) = await policies.AppliesToAsync(admin.Account, pso, cancellationToken);
            if (policies.CheckProtected(request, admin, Action, pso, reachesProtected) is { } protectedRefusal)
            {
                return protectedRefusal;
            }

            // A new maximum age, or a precedence that lets this policy win, can make the admin's own password expire.
            if ((changed.Contains(PasswordSettingsText.MaximumAge) || changed.Contains(PasswordSettingsText.Precedence)) &&
                await selfGuard.CheckAsync(admin, merged.Settings, pso.AppliesTo.Select(link => link.Id), pso.AppliesToUnknown, cancellationToken) is { } self)
            {
                return policies.Refuse(request, admin, Action, pso.Label, self.Code, self.Message, self.Reason);
            }

            var stored = PasswordSettingsText.Stored(merged);
            var modifications = changed
                .Select(name => new AdminModification(name, pso.Entry.Raw(name), stored[name] is { } value ? [Encoding.UTF8.GetBytes(value)] : []))
                .ToList();
            var outcome = await policies.Objects.Directory.ModifyAsync(admin.Account, pso.Id, modifications, permissive: false, cancellationToken);
            if (outcome == AdminChangeOutcome.Done)
            {
                policies.Changed(admin, pso, changed, merged.Settings);
                return await policies.ReadAsync(admin.Account, id, cancellationToken) is { } updated
                    ? BrokerResponse.Ok(request.Id, await policies.DetailsAsync(admin.Account, updated, cancellationToken))
                    : AdminActions.NotFound(request);
            }

            if (outcome != AdminChangeOutcome.Conflict || attempt == MaxAttempts)
            {
                return policies.Failed(request, admin, Action, pso.Label, outcome);
            }
        }
    }

    /// <summary>What's in the directory now, with what the admin changed (where <paramref name="seen"/> and <paramref name="wanted"/> differ).</summary>
    private static PasswordSettingsValues Merge(PasswordSettingsValues current, PasswordSettingsValues seen, PasswordSettingsValues wanted)
    {
        T Pick<T>(Func<PasswordSettingsValues, T> field) => EqualityComparer<T>.Default.Equals(field(seen), field(wanted)) ? field(current) : field(wanted);
        T PickSetting<T>(Func<PasswordSettings, T> field) => Pick(values => field(values.Settings));
        return new PasswordSettingsValues(
            Pick(values => values.Precedence),
            PasswordSettingsText.Same(seen, wanted, PasswordSettingsText.Description) ? current.Description : PasswordSettingsText.CleanDescription(wanted.Description),
            new PasswordSettings(
                PickSetting(settings => settings.MinimumLength),
                PickSetting(settings => settings.ComplexityRequired),
                PickSetting(settings => settings.ReversibleEncryption),
                PickSetting(settings => settings.HistoryLength),
                PickSetting(settings => settings.MinimumAge),
                PickSetting(settings => settings.MaximumAge),
                PickSetting(settings => settings.LockoutThreshold),
                PickSetting(settings => settings.LockoutDuration),
                PickSetting(settings => settings.LockoutObservationWindow)));
    }
}
