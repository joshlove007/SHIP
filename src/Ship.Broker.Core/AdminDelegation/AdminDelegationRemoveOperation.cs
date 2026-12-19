using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// <see cref="AdminDelegationOperations.Remove"/>: takes delegated permissions back from an OU, as the admin, after a recent
/// sign-in. Only entries the wizard could have added are removed (the OU's own allow entries that what's below inherits,
/// for accounts that aren't admins, the system or part of how Windows works), each matched exactly, and only from the
/// permissions the admin looked at. Entries for the admin, the admin group or a group in it (an admin's route into the
/// console, see <see cref="AdminDelegationActions.RoutesAsync"/>) stay, and so do entries for accounts SHIP can't follow. The DACL is written back only if it's still what was
/// read; otherwise everything is read and checked again.
/// </summary>
public sealed class AdminDelegationRemoveOperation(AdminDelegationActions actions) : IDirectoryWriteOperation
{
    private const string Action = "remove delegated permissions";

    public string Name => AdminDelegationOperations.Remove;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminDelegationRemoveRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { ObjectGuid: not null } target ||
            input.Entries is not { Count: > 0 and <= AdminDelegationRemoveRequest.MaxEntries } specs || specs.Any(spec => spec is null || SecurityIdentifiers.Canonical(spec.Sid) is null) ||
            input.Version is not { Length: 64 } version || !version.All(Uri.IsHexDigit))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        specs = [.. specs.Distinct()];
        AdminObjectState? state = null;
        for (var attempt = 1; attempt <= AdminDelegationActions.MaxAttempts; attempt++)
        {
            // Read on every attempt, before anything else: a retry checks the settings as they are now, and a section that
            // can't be used refuses with nothing removed.
            var policy = actions.Policy;
            (state, var missing) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
            if (state is null)
            {
                return missing!;
            }

            if (!policy.AllowDelegation)
            {
                return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.DelegationDisabled,
                    "Delegate control is turned off on this broker.", "delegation is turned off in the policy");
            }

            if (AdminDelegationActions.TargetProblem(state) is { } problem)
            {
                return actions.Refuse(request, admin, Action, state, AdminErrorCodes.WrongKind, problem, "not an OU SHIP changes the permissions of");
            }

            if (specs.Count > policy.MaxEntriesPerChange)
            {
                return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.TooMany,
                    $"That's more permission entries than one change may remove here ({policy.MaxEntriesPerChange}). Remove fewer at once.",
                    $"{specs.Count} entries, more than AdminDelegation:MaxEntriesPerChange");
            }

            if (actions.RecentSignIn(request, admin, state, Action) is { } stale)
            {
                return stale;
            }

            var (descriptor, unreadable) = await actions.ReadSecurityAsync(request, admin, state, Action, cancellationToken);
            if (descriptor is null)
            {
                return unreadable!;
            }

            // The admin chose from what they saw; later attempts only follow a change that raced the write.
            if (attempt == 1 && !string.Equals(descriptor.Version, version, StringComparison.OrdinalIgnoreCase))
            {
                return actions.Refuse(request, admin, Action, state, AdminErrorCodes.ChangedMeanwhile,
                    "These permissions changed since you opened them. Reload them and choose again.", "the permissions changed since the admin read them");
            }

            List<AccessEntry> removed = [];
            foreach (var spec in specs)
            {
                var matches = descriptor.Entries.Where(entry => Matches(entry, spec)).ToList();
                if (matches.Count == 0)
                {
                    return actions.Refuse(request, admin, Action, state, AdminErrorCodes.ChangedMeanwhile,
                        "A permission you chose isn't there anymore. Reload them and choose again.", "an entry to remove isn't there");
                }

                if (matches.Any(entry => !AdminDelegationActions.IsRemovable(entry)))
                {
                    return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.NotRemovable,
                        "SHIP only takes back permissions given on this OU to accounts that aren't admins or built in. Change the others in ADUC.",
                        $"entry for {spec.Sid} isn't one SHIP removes");
                }

                removed.AddRange(matches.Where(entry => !removed.Any(known => ReferenceEquals(known, entry))));
            }

            // One choice can match several identical entries, all removed, so the limit counts what would go.
            if (removed.Count > policy.MaxEntriesPerChange)
            {
                return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.TooMany,
                    $"That's more permission entries than one change may remove here ({policy.MaxEntriesPerChange}). Remove fewer at once.",
                    $"{removed.Count} entries, more than AdminDelegation:MaxEntriesPerChange");
            }

            // Entries for the admin, the admin group or a group in it could be what lets an admin change this OU, its
            // permissions or the groups in it (their route into the console), so taking those back is left to ADUC. Checked
            // again on every attempt: a group added to the admin group meanwhile counts.
            var routeChecks = await actions.RoutesAsync(admin, removed.Select(entry => entry.Sid), cancellationToken);
            if (routeChecks.Values.Any(isRoute => isRoute != false))
            {
                var unknown = !routeChecks.Values.Any(isRoute => isRoute == true);
                return actions.Refuse(request, admin, Action, state, AdminErrorCodes.SelfAction,
                    unknown
                        ? "SHIP can't tell whether a permission you chose is given to an admin's route into the admin console, so it leaves it. Change it in ADUC."
                        : "A permission you chose is given to you, the admin group or a group in it, so taking it back could take away an admin's own access. Change it in ADUC.",
                    unknown
                        ? "whether an entry's account is the admin group or in it couldn't be told"
                        : "an entry to remove is the admin's own, the admin group's or a group's in it");
            }

            // Named before writing, so the audit never depends on directory reads after the change was made.
            var catalog = await actions.NamesAsync(admin, cancellationToken);
            var trustees = await actions.NameAsync(admin, removed.Select(entry => entry.Sid), cancellationToken);
            var described = removed.Select(entry => AdminDelegationActions.Describe(entry, trustees[entry.Sid], catalog, isDomain: false)).ToList();
            var kept = descriptor.Entries.Where(entry => !removed.Any(known => ReferenceEquals(known, entry))).ToList();
            var outcome = await actions.Directory.WriteDaclAsync(admin.Account, state.Id, descriptor, descriptor.WithEntries(kept), cancellationToken);
            if (outcome is AdminChangeOutcome.Done or AdminChangeOutcome.Unverified)
            {
                // Written either way: a write whose read-back differs is recorded as made, never tried again (its entries
                // would then look like they were gone before).
                actions.Removed(admin, state, described);
                if (outcome == AdminChangeOutcome.Unverified)
                {
                    actions.Unverified(admin, state, Action);
                }

                break;
            }

            if (outcome != AdminChangeOutcome.Conflict || attempt == AdminDelegationActions.MaxAttempts)
            {
                return actions.Failed(request, admin, Action, state, outcome);
            }
        }

        var (after, unreadable2) = await actions.ReadSecurityAsync(request, admin, state!, Action, cancellationToken);
        return after is null ? unreadable2! : BrokerResponse.Ok(request.Id, await actions.PermissionsAsync(admin, state!, after, cancellationToken));
    }

    /// <summary>The entry exactly as the portal named it (an explicit or inherited one; whether it may go is checked separately).</summary>
    private static bool Matches(AccessEntry entry, AdminAccessEntrySpec spec) =>
        entry.IsKnownType && entry.IsAllow == spec.Allow && entry.Mask == spec.Mask && entry.Flags == spec.Flags &&
        entry.ObjectType == spec.ObjectType && entry.InheritedObjectType == spec.InheritedObjectType &&
        string.Equals(entry.Sid, SecurityIdentifiers.Canonical(spec.Sid), StringComparison.OrdinalIgnoreCase);
}
