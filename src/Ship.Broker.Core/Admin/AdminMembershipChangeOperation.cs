using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminObjectOperations.ChangeMembership"/>: adds every member to (or removes it from) every group, as the admin.
/// Groups and members are read from the directory by objectGUID first, and only the DNs read there are written. Adding
/// changes each group in one LDAP modify, and adding a member who's already there is fine. Removing takes the members the
/// group's member list shows in one strict modify (one removed meanwhile stops it), and members the list can't show (it's
/// hidden, unreadable or longer than SHIP reads) one strict modify each, where one that isn't there is simply skipped; so exactly what
/// was removed is known, and that is what's put back if the removal took the admin out of the admin group, or took away a
/// must-change user's only allow of changing their password (<see cref="MustChangeMembers"/>).
/// </summary>
/// <remarks>
/// A removal that would take the acting admin out of the admin group, directly or through nested groups (Jordan in IT, IT in
/// SHIP Admins), is refused, and so is one where that can't be told (<see cref="AdminGroupRoutes"/>).
/// </remarks>
public sealed class AdminMembershipChangeOperation(
    AdminObjectActions actions, AdminObjects objects, AdminGroupRoutes routes, AdminConsoleAccess access, MustChangeMembers mustChange, AppAccountGuard appAccounts) : IDirectoryWriteOperation
{
    public string Name => AdminObjectOperations.ChangeMembership;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminMembershipChangeRequest>(request, out var input) ||
            input.Groups is not { Count: > 0 and <= AdminMembershipChangeRequest.MaxGroups } ||
            input.Members is not { Count: > 0 and <= AdminMembershipChangeRequest.MaxMembers } ||
            Parse(input.Groups) is not { } groupTargets || Parse(input.Members) is not { } memberTargets)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = input.Add ? "add to group" : "remove from group";
        var (admin, refusal) = await actions.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        // Check everything before changing anything, so a refusal never leaves half the groups changed.
        var members = new List<AdminObjectState>();
        foreach (var target in memberTargets)
        {
            if (await objects.ReadAsync(admin.Account, target, cancellationToken) is not { } member)
            {
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "One of the members doesn't exist, or you can't see it.");
            }

            if (!AdminObjectText.IsPrincipal(member.Details.Summary.Kind) && !member.Details.ObjectClasses.Contains("foreignSecurityPrincipal", StringComparer.OrdinalIgnoreCase))
            {
                return actions.Refuse(request, admin, action, member, AdminErrorCodes.WrongKind,
                    $"{member.Details.Summary.Name} can't be a group member. Members are users, groups, computers and contacts.", "not something that can be a member");
            }

            if (await actions.CheckAsync(request, admin, member, action, needsRecentSignIn: false, ownAccountTab: false, cancellationToken) is { } refused)
            {
                return refused;
            }

            members.Add(member);
        }

        var groups = new List<AdminObjectState>();
        foreach (var target in groupTargets)
        {
            if (await objects.ReadAsync(admin.Account, target, cancellationToken) is not { } group)
            {
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "One of the groups doesn't exist, or you can't see it.");
            }

            if (group.Details.Summary.Kind != AdminObjectKind.Group)
            {
                return actions.Refuse(request, admin, action, group, AdminErrorCodes.WrongKind, $"{group.Details.Summary.Name} isn't a group.", "not a group");
            }

            if (members.Any(member => member.Id == group.Id))
            {
                return actions.Refuse(request, admin, action, group, BrokerErrorCodes.InvalidRequest, "A group can't be a member of itself.", "a group can't contain itself");
            }

            if (!input.Add && IsAdminGroup(group) && members.Any(member => AdminSelfChanges.IsSelf(admin, member.Details.Summary.Kind, member.Id, member.Details.Sid)))
            {
                return actions.Refuse(request, admin, action, group, AdminErrorCodes.SelfAction,
                    "You can't remove yourself from the group that runs the directory admin console. Ask another admin.", "admin tried to remove themselves from the admin group");
            }

            if (input.Add && appAccounts.IsReadersGroup(group.Id))
            {
                if (members.Any(member => AdminSelfChanges.IsSelf(admin, member.Details.Summary.Kind, member.Id, member.Details.Sid)))
                {
                    return actions.Refuse(request, admin, action, group, AdminErrorCodes.SelfAction, AppAccounts.SelfJoinMessage, "admin tried to add themselves to the app readers group");
                }

                foreach (var member in members)
                {
                    if (await appAccounts.JoinProblemAsync(group.Id, member.Entry.DistinguishedName, cancellationToken) is { } problem)
                    {
                        return actions.Refuse(request, admin, action, group, AdminErrorCodes.WrongKind, problem, "only the app accounts may join the app readers group");
                    }
                }
            }

            if (await actions.CheckAsync(request, admin, group, action, needsRecentSignIn: false, ownAccountTab: false, cancellationToken) is { } refused)
            {
                return refused;
            }

            if (input.Add && !actions.Gate.HasStrictRecentSignIn(admin) && await routes.AddsAdminsAsync(admin, group, cancellationToken))
            {
                var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
                return actions.Refuse(request, admin, action, group, code, message, reason + " (adding to the admin group)");
            }

            groups.Add(group);
        }

        // Removing the admin, or a group, could cut the admin's route into the admin group.
        if (!input.Add && members.Any(member => member.Details.Summary.Kind == AdminObjectKind.Group || AdminSelfChanges.IsSelf(admin, member.Details.Summary.Kind, member.Id, member.Details.Sid)))
        {
            var removed = members.SelectMany(member => groups.Select(group => new AdminGroupRoutes.Edge(member.Id, group.Id))).ToList();
            if (await routes.KeepsAdminAsync(admin, removed, removedGroups: null, cancellationToken) != true)
            {
                return actions.Refuse(request, admin, action, groups[0], AdminErrorCodes.SelfAction,
                    "This could take you out of the group that runs the directory admin console, through the groups you're in it by (or SHIP can't tell that it wouldn't). Ask another admin.",
                    "the removal could take the admin out of the admin group, or that couldn't be told");
            }
        }

        var names = string.Join(", ", members.Select(member => member.Details.Summary.SamAccountName ?? member.Details.Summary.Name));
        var outcomes = new List<AdminMembershipOutcome>();
        var watch = await mustChange.WatchAsync(admin.Account, members.Where(member => member.Details.Summary.Kind == AdminObjectKind.User).Select(member => member.Id), cancellationToken);
        foreach (var group in groups)
        {
            // Each group's events name that group and the members, not the other groups.
            using var focus = AuditScope.Focus([(group.Id, group.Details.Sid), .. members.Select(member => ((Guid?)member.Id, member.Details.Sid))]);
            var (outcome, removed) = input.Add
                ? (await actions.ApplyAsync(admin, action, group,
                    () => objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", [], Dns(members))], permissive: true, cancellationToken)), [])
                : await RemoveAsync(admin, action, group, members, cancellationToken);
            // Once removed, the check and any putting back finish even if the portal goes away; only what this removed is put back.
            if (removed.Count > 0 &&
                await access.AfterRemovalAsync(admin,
                    () => objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", [], Dns(removed))], permissive: true, CancellationToken.None),
                    CancellationToken.None) is not AdminConsoleAccess.Kept.Yes and var kept)
            {
                var message = kept == AdminConsoleAccess.Kept.PutBack ? AdminConsoleAccess.PutBackMessage : AdminConsoleAccess.NotPutBackMessage;
                var refused = actions.Refuse(request, admin, $"{action} ({names})", group, AdminErrorCodes.SelfAction, message,
                    kept == AdminConsoleAccess.Kept.PutBack ? "it would have removed the admin from the admin group, so it was put back" : "it removed the admin from the admin group and couldn't be put back");
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, refused.ErrorCode, refused.ErrorMessage, PartlyDone: kept != AdminConsoleAccess.Kept.PutBack));
            }
            else if (input.Add && outcome == AdminChangeOutcome.Done && TakeOut(group, await watch.StrandedAsync()) is { Count: > 0 } stranded)
            {
                // Taken out again, strictly: they weren't members before this add.
                var undo = await TakeBackAsync(admin, group, new AdminModification("member", Dns(stranded), []), permissive: false);
                var who = string.Join(", ", stranded.Select(member => member.Details.Summary.Name));
                var message = undo == AdminChangeOutcome.Done
                    ? $"{who} must change their password at next sign-in, and in this group might not be allowed to (it's denied to the group, or SHIP couldn't tell), so they couldn't sign in. They were taken out of it again; any others were added."
                    : $"{who} must change their password at next sign-in, and in this group might not be allowed to (it's denied to the group, or SHIP couldn't tell), so they couldn't sign in. SHIP couldn't take them out of it again; remove them, or clear \"must change password\".";
                var refused = actions.Refuse(request, admin, $"{action} ({names})", group, AdminErrorCodes.MustChangeNotPossible, message,
                    undo == AdminChangeOutcome.Done ? "users who must change their password might not be allowed to in the group, so they were taken out again" : "users who must change their password might not be allowed to in the group, and couldn't be taken out again");
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, refused.ErrorCode, refused.ErrorMessage,
                    PartlyDone: undo != AdminChangeOutcome.Done || members.Count > stranded.Count));
            }
            else if (!input.Add && removed.Count > 0 && PutBack(removed, await watch.StrandedAsync([.. removed.Select(member => member.Id)])) is { Count: > 0 } restore)
            {
                // Put back: this removal took them out, and it may have taken away their only allow of changing their password.
                var back = await TakeBackAsync(admin, group, new AdminModification("member", [], Dns(restore)), permissive: true);
                var who = string.Join(", ", restore.Select(member => member.Details.Summary.Name));
                var message = back == AdminChangeOutcome.Done
                    ? $"{who} must change their password at next sign-in, and outside this group might not be allowed to (the group is what allows it, or SHIP couldn't tell), so they couldn't sign in. They were put back in it; any others were removed."
                    : $"{who} must change their password at next sign-in, and outside this group might not be allowed to (the group is what allows it, or SHIP couldn't tell), so they couldn't sign in. SHIP couldn't put them back in it; add them again, or clear \"must change password\".";
                var refused = actions.Refuse(request, admin, $"{action} ({names})", group, AdminErrorCodes.MustChangeNotPossible, message,
                    back == AdminChangeOutcome.Done ? "users who must change their password might not be allowed to outside the group, so they were put back" : "users who must change their password might not be allowed to outside the group, and couldn't be put back");
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, refused.ErrorCode, refused.ErrorMessage,
                    PartlyDone: back != AdminChangeOutcome.Done || removed.Count > restore.Count));
            }
            else if (outcome == AdminChangeOutcome.Done)
            {
                actions.Done(admin, $"{action} ({names})", group);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, true));
            }
            else
            {
                var failed = actions.Failed(request, admin, $"{action} ({names})", group, outcome);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, failed.ErrorCode, failed.ErrorMessage, PartlyDone: removed.Count > 0));
            }
        }

        return BrokerResponse.Ok(request.Id, new AdminMembershipChangeResult(outcomes));
    }

    /// <summary>
    /// Takes a change back for users it would have left unable to sign in. The change is already made, so this finishes even
    /// if the portal goes away, and a directory call that throws counts as failed, so what was done is still reported.
    /// </summary>
    private async Task<AdminChangeOutcome> TakeBackAsync(AdminSession admin, AdminObjectState group, AdminModification modification, bool permissive)
    {
        try
        {
            return await objects.Directory.ModifyAsync(admin.Account, group.Id, [modification], permissive, CancellationToken.None);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return AdminChangeOutcome.Failed;
        }
    }

    private static List<byte[]> Dns(IEnumerable<AdminObjectState> members) =>
        [.. members.Select(member => System.Text.Encoding.UTF8.GetBytes(member.Entry.DistinguishedName))];

    /// <summary>
    /// Whether the group's member list read before the change shows every member: not cut short, not hidden by the broker
    /// policy, and not empty, since a list the admin's permissions don't let them read comes back empty too.
    /// </summary>
    private bool ListsEveryMember(AdminObjectState group) =>
        !group.Entry.IsTruncated("member") && !objects.Rules.NeverRead.Contains("member") && group.Entry.Raw("member").Count > 0;

    /// <summary>Of the users a removal left unable to change their password, the ones it removed, to put back.</summary>
    private static List<AdminObjectState> PutBack(IReadOnlyList<AdminObjectState> removed, IReadOnlyList<(AdminObjectState User, bool Denied, bool WasAllowed)> stranded) =>
        [.. removed.Where(member => stranded.Any(item => item.User.Id == member.Id))];

    /// <summary>
    /// Of the users an add left unable to change their password, the ones to take out of the group again: never one the
    /// group's member list showed before the add (the add didn't make them a member), and unless they were allowed to before
    /// and now certainly aren't (so the add did make them a member), only one the full list showed wasn't there: when SHIP
    /// can't tell whether they may change it now, or couldn't before (the deny may be old, and the add may have changed
    /// nothing).
    /// </summary>
    private List<AdminObjectState> TakeOut(AdminObjectState group, IReadOnlyList<(AdminObjectState User, bool Denied, bool WasAllowed)> stranded)
    {
        var complete = ListsEveryMember(group);
        var listed = group.Entry.Texts("member").Select(AdminObjectText.ParseLink).ToList();
        return [.. stranded
            .Where(item => !listed.Any(link => link.Id == item.User.Id || AdminDirectoryText.SameDn(link.DistinguishedName, item.User.Entry.DistinguishedName)) &&
                           ((item.Denied && item.WasAllowed) || complete))
            .Select(item => item.User)];
    }

    /// <summary>
    /// Removes the members from one group, strictly, and says exactly which were removed. Members the list shows go in one
    /// modify, which fails as a whole when one was removed meanwhile; members it can't show (the list is hidden, unreadable or
    /// longer than SHIP reads) go one at a time, and one that turns out not to be there is skipped. A member the full list
    /// doesn't show isn't in the group, so nothing is sent for it.
    /// </summary>
    private async Task<(AdminChangeOutcome Outcome, List<AdminObjectState> Removed)> RemoveAsync(
        AdminSession admin, string action, AdminObjectState group, IReadOnlyList<AdminObjectState> members, CancellationToken cancellationToken)
    {
        var complete = ListsEveryMember(group);
        var listed = group.Entry.Texts("member").Select(AdminObjectText.ParseLink).ToList();
        var seen = members.Where(member => listed.Any(link => link.Id == member.Id || AdminDirectoryText.SameDn(link.DistinguishedName, member.Entry.DistinguishedName))).ToList();
        var unseen = complete ? [] : members.Where(member => !seen.Contains(member)).ToList();
        var removed = new List<AdminObjectState>();
        var outcome = AdminChangeOutcome.Done;
        if (seen.Count > 0)
        {
            outcome = await actions.ApplyAsync(admin, action, group,
                () => objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", Dns(seen), [])], permissive: false, cancellationToken));
            if (outcome == AdminChangeOutcome.Done)
            {
                removed.AddRange(seen);
            }
        }

        foreach (var member in outcome == AdminChangeOutcome.Done ? unseen : [])
        {
            // After a removal, the rest finishes even if the portal goes away, so the admin's access is always checked.
            var token = removed.Count > 0 ? CancellationToken.None : cancellationToken;
            AdminChangeOutcome one;
            try
            {
                one = await actions.ApplyAsync(admin, action, group,
                    () => objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", Dns([member]), [])], permissive: false, token));
            }
            catch (Exception ex) when (ex is not OperationCanceledException && removed.Count > 0)
            {
                // Some were removed already: what they were must still be checked (and perhaps put back), so this stops here.
                outcome = AdminChangeOutcome.Failed;
                break;
            }

            if (one == AdminChangeOutcome.Done)
            {
                removed.Add(member);
            }
            else if (one is not (AdminChangeOutcome.Conflict or AdminChangeOutcome.ValueRejected))
            {
                // Active Directory reports a member that isn't there as one of those two; anything else is a failure.
                outcome = one;
                break;
            }
        }

        return (outcome, removed);
    }

    private bool IsAdminGroup(AdminObjectState group) => actions.Gate.Policy.IsAdminGroup(group.Details.Summary.SamAccountName, group.Entry.DistinguishedName);

    private static List<AdminTarget>? Parse(IReadOnlyList<string> values)
    {
        var targets = new List<AdminTarget>();
        foreach (var value in values)
        {
            if (AdminTarget.Parse(value) is not { } target)
            {
                return null;
            }

            if (!targets.Contains(target))
            {
                targets.Add(target);
            }
        }

        return targets;
    }
}
