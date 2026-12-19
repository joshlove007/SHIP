using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// Works out exactly what a delegation adds to an OU, with every rule checked from a fresh read: the policy, the OU (and
/// what's inside it), the trustees, the tasks and custom permissions, the warnings, and the OU's permissions as they are now.
/// Preview shows the result; Apply runs it again, so a change made meanwhile is checked like the first time.
/// </summary>
public sealed class AdminDelegationPlanner(AdminDelegationActions actions)
{
    /// <summary>Everything a delegation needs, once every rule passed.</summary>
    /// <param name="Planned">Every entry the choices make, whether or not it's there already.</param>
    /// <param name="ToAdd">The planned entries that aren't there yet, in the order they're written.</param>
    /// <param name="Token">Names <see cref="Planned"/> and <see cref="ToAdd"/> for this OU (<see cref="AdminDelegationActions.PlanToken"/>).</param>
    public sealed record Plan(
        AdminSession Admin,
        AdminObjectState State,
        SecurityDescriptorData Descriptor,
        AdminDelegationPolicy Policy,
        IReadOnlyList<AdminTrustee> Trustees,
        IReadOnlyList<DelegationRules.PlannedEntry> Planned,
        IReadOnlyList<AccessEntry> ToAdd,
        IReadOnlyList<string> Warnings,
        string Token,
        AccessNameCatalog Catalog);

    /// <summary>Whether a request is well formed: who, what and (for Apply) the plan, within the limits.</summary>
    public static bool IsValid(AdminDelegationRequest? input) =>
        input is { Trustees: { Count: > 0 and <= AdminDelegationRequest.MaxTrustees } trustees, Tasks: { Count: <= AdminDelegationRequest.MaxTasks } tasks } &&
        trustees.All(key => key is AdminDelegationRequest.Everyone or AdminDelegationRequest.AuthenticatedUsers ||
                            (key is { Length: 36 } && Guid.TryParseExact(key, "D", out var id) && id != Guid.Empty)) &&
        tasks.All(DelegationTasks.IsKnown) &&
        (input.Custom is null || IsValid(input.Custom)) &&
        (tasks.Count > 0 || input.Custom is not null) &&
        (input.Plan is null || (input.Plan.Length == 64 && input.Plan.All(Uri.IsHexDigit)));

    private static bool IsValid(AdminDelegationCustom custom) =>
        custom.AppliesTo is { Length: > 0 and <= AdminDelegationCustom.MaxRightLength } appliesTo && !appliesTo.Any(char.IsControl) &&
        custom.Rights is { Count: > 0 and <= AdminDelegationCustom.MaxRights } rights &&
        rights.All(right => right is { Length: > 0 and <= AdminDelegationCustom.MaxRightLength } && !right.Any(char.IsControl));

    /// <summary>The plan, or the refusal (logged). The caller entered the console already and checked the request's shape.</summary>
    public async Task<(Plan? Plan, BrokerResponse? Refusal)> PlanAsync(
        BrokerRequest request, AdminSession admin, AdminDelegationRequest input, string action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(input);

        // Read before anything else: if the section can't be used, the request is refused with nothing planned or changed.
        var policy = actions.Policy;
        var (state, missing) = await actions.ReadAsync(request, admin, AdminTarget.Parse(input.Target)!, action, cancellationToken);
        if (state is null)
        {
            return (null, missing);
        }

        if (!policy.AllowDelegation)
        {
            return (null, actions.Refuse(request, admin, action, state, AdminDelegationErrorCodes.DelegationDisabled,
                "Delegate control is turned off on this broker.", "delegation is turned off in the policy"));
        }

        if (AdminDelegationActions.TargetProblem(state) is { } problem)
        {
            return (null, actions.Refuse(request, admin, action, state, AdminErrorCodes.WrongKind, problem, "not an OU SHIP changes the permissions of"));
        }

        if (input.Custom is not null && !policy.AllowCustomPermissions)
        {
            return (null, actions.Refuse(request, admin, action, state, AdminDelegationErrorCodes.CustomDisabled,
                "Custom permissions are turned off on this broker. Pick from the common tasks.", "custom permissions are turned off in the policy"));
        }

        var (inside, _) = await actions.InsideAsync(admin, state, cancellationToken);
        if (inside is not null)
        {
            return (null, actions.Refuse(request, admin, action, state, inside));
        }

        var (trustees, refused) = await actions.TrusteesAsync(admin, input.Trustees, policy, cancellationToken);
        if (refused is not null)
        {
            return (null, actions.Refuse(request, admin, action, state, refused));
        }

        var catalog = await actions.NamesAsync(admin, cancellationToken);
        var planned = new List<DelegationRules.PlannedEntry>();
        var warnings = new List<string>();
        foreach (var trustee in trustees)
        {
            if (trustee.IsBroad)
            {
                warnings.Add($"{trustee.Name} holds (nearly) every account in the domain, so everyone gets these permissions.");
            }

            foreach (var key in input.Tasks.Distinct(StringComparer.Ordinal))
            {
                var (task, off) = actions.Task(key);
                if (task is null)
                {
                    return (null, actions.Refuse(request, admin, action, state, AdminDelegationErrorCodes.TaskUnavailable,
                        $"That task can't be used here: {off}", $"task {key} unavailable: {off}"));
                }

                var (entries, unavailable) = DelegationRules.TaskEntries(task, trustee.Sid, catalog);
                if (entries is null)
                {
                    return (null, actions.Refuse(request, admin, action, state, AdminDelegationErrorCodes.TaskUnavailable,
                        $"\u201c{task.Name}\u201d can't be used here: {unavailable}", $"task {task.Key} unavailable: {unavailable}"));
                }

                planned.AddRange(entries.Select(entry => new DelegationRules.PlannedEntry(entry, trustee, task.Name)));
                if (task.Warning is { } warning && !trustee.IsPrivileged)
                {
                    warnings.Add($"{trustee.Name}: {warning}");
                }

                // Tasks get the same check as custom permissions for what they let someone write, unless they warn already.
                foreach (var risky in entries.Select(entry => DelegationRules.TakeoverWrite(entry, catalog)).OfType<string>().Distinct(StringComparer.Ordinal))
                {
                    if (!trustee.IsPrivileged && task.Warning is null)
                    {
                        warnings.Add($"{trustee.Name}: \u201c{task.Name}\u201d lets them write {risky}, which can let them take over the objects it applies to (for example through resource-based delegation).");
                    }
                }
            }

            if (input.Custom is { } custom)
            {
                var (entries, customWarnings, customRefusal) = DelegationRules.CustomEntries(custom, trustee.Sid, catalog, actions.Objects.Rules.NeverRead);
                if (customRefusal is not null)
                {
                    return (null, actions.Refuse(request, admin, action, state, customRefusal));
                }

                planned.AddRange(entries.Select(entry => new DelegationRules.PlannedEntry(entry, trustee, "Custom permissions")));
                if (!trustee.IsPrivileged)
                {
                    warnings.AddRange(customWarnings.Distinct(StringComparer.Ordinal).Select(warning => $"{trustee.Name}: {warning}"));
                }
            }
        }

        planned = [.. planned.Where((item, index) => !planned.Take(index).Any(earlier => earlier.Entry.SameAs(item.Entry)))];
        if (planned.Count > policy.MaxEntriesPerChange)
        {
            return (null, actions.Refuse(request, admin, action, state, AdminDelegationErrorCodes.TooMany,
                $"That's {planned.Count} permission entries, more than one change may add here ({policy.MaxEntriesPerChange}). Delegate to fewer people or tasks at once.",
                $"{planned.Count} entries planned, more than AdminDelegation:MaxEntriesPerChange"));
        }

        var (descriptor, unreadable) = await actions.ReadSecurityAsync(request, admin, state, action, cancellationToken);
        if (descriptor is null)
        {
            return (null, unreadable);
        }

        if (!descriptor.IsCanonical)
        {
            return (null, actions.Refuse(request, admin, action, state, AdminDelegationErrorCodes.NotCanonical,
                "This OU's permissions aren't in the order Windows keeps them in, so SHIP doesn't add to them. Open them in ADUC, which offers to put them in order, then try again.",
                "the DACL isn't in canonical order"));
        }

        var own = descriptor.Entries.Where(entry => !entry.IsInherited).ToList();
        var toAdd = planned.Select(item => item.Entry).Where(entry => !own.Any(existing => existing.SameAs(entry))).ToList();
        var token = AdminDelegationActions.PlanToken(state.Id, [.. planned.Select(item => item.Entry)], toAdd);
        return (new Plan(admin, state, descriptor, policy, trustees, planned, toAdd, [.. warnings.Distinct(StringComparer.Ordinal)], token, catalog), null);
    }

    /// <summary>The entries <paramref name="plan"/> adds, decoded for the preview and the audit log.</summary>
    public static IReadOnlyList<AdminAccessEntry> Describe(Plan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        return [.. plan.ToAdd.Select(entry => AdminDelegationActions.Describe(entry, plan.Planned.First(item => item.Entry.SameAs(entry)).Trustee, plan.Catalog, isDomain: false) with
        {
            Task = plan.Planned.First(item => item.Entry.SameAs(entry)).Source,
        })];
    }

    /// <summary>The OU's entries with the plan's added after its own ones (deny, then allow) and before inherited ones, as Windows orders them.</summary>
    public static IReadOnlyList<AccessEntry> WithAdded(Plan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var entries = plan.Descriptor.Entries.ToList();
        var at = entries.TakeWhile(entry => !entry.IsInherited).Count();
        entries.InsertRange(at, plan.ToAdd);
        return entries;
    }

    /// <summary>The request's target as an objectGUID, for operations that checked <see cref="IsValid(AdminDelegationRequest?)"/> first.</summary>
    public static BrokerResponse? CheckTarget(BrokerRequest request, AdminDelegationRequest input) =>
        AdminTarget.Parse(input?.Target) is { ObjectGuid: not null } ? null : BrokerRequests.InvalidRequest(request);
}
