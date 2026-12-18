using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminObjectOperations.ChangeMembership"/>: adds every member to (or removes it from) every group, as the admin.
/// Groups and members are read from the directory by objectGUID first, and only the DNs read there are written. Each group
/// changes in one LDAP modify; adding a member who's already there, or removing one who isn't, is fine.
/// </summary>
/// <remarks>
/// A removal that would take the acting admin out of the admin group, directly or through nested groups (Josh in IT, IT in
/// SHIP Admins), is refused, and so is one where that can't be told (<see cref="AdminGroupRoutes"/>).
/// </remarks>
public sealed class AdminMembershipChangeOperation(AdminObjectActions actions, AdminObjects objects, AdminGroupRoutes routes, AdminAccountLocks locks) : IBrokerOperation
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

            if (actions.Check(request, admin, member, action, needsRecentSignIn: false) is { } refused)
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

            if (!input.Add && IsAdminGroup(group) && members.Any(member => AdminSelfChanges.IsSelf(admin, member.Details.Sid)))
            {
                return actions.Refuse(request, admin, action, group, AdminErrorCodes.SelfAction,
                    "You can't remove yourself from the group that runs the directory admin console. Ask another admin.", "admin tried to remove themselves from the admin group");
            }

            if (actions.Check(request, admin, group, action, needsRecentSignIn: false) is { } refused)
            {
                return refused;
            }

            groups.Add(group);
        }

        // Removing the admin, or a group, could cut the admin's route into the admin group. Checked and written under the
        // admin's routes lock, so two of their own removals can't each rely on the route the other removes.
        using var held = input.Add ? null : await locks.EnterRoutesAsync(admin, cancellationToken);
        if (!input.Add && members.Any(member => member.Details.Summary.Kind == AdminObjectKind.Group || AdminSelfChanges.IsSelf(admin, member.Details.Sid)))
        {
            var removed = members.SelectMany(member => groups.Select(group => new AdminGroupRoutes.Edge(member.Id, group.Id))).ToList();
            if (await routes.KeepsAdminAsync(admin, removed, removedGroups: null, cancellationToken) != true)
            {
                return actions.Refuse(request, admin, action, groups[0], AdminErrorCodes.SelfAction,
                    "This could take you out of the group that runs the directory admin console, through the groups you're in it by (or SHIP can't tell that it wouldn't). Ask another admin.",
                    "the removal could take the admin out of the admin group, or that couldn't be told");
            }
        }

        var dns = members.Select(member => System.Text.Encoding.UTF8.GetBytes(member.Entry.DistinguishedName)).ToList();
        var names = string.Join(", ", members.Select(member => member.Details.Summary.SamAccountName ?? member.Details.Summary.Name));
        var outcomes = new List<AdminMembershipOutcome>();
        foreach (var group in groups)
        {
            var modification = new AdminModification("member", input.Add ? [] : dns, input.Add ? dns : []);
            var outcome = await actions.ApplyAsync(admin, action, group,
                () => objects.Directory.ModifyAsync(admin.Account, group.Id, [modification], permissive: true, cancellationToken));
            if (outcome == AdminChangeOutcome.Done)
            {
                actions.Done(admin, $"{action} ({names})", group);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, true));
            }
            else
            {
                var failed = actions.Failed(request, admin, $"{action} ({names})", group, outcome);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, failed.ErrorCode, failed.ErrorMessage));
            }
        }

        return BrokerResponse.Ok(request.Id, new AdminMembershipChangeResult(outcomes));
    }

    private bool IsAdminGroup(AdminObjectState group)
    {
        var configured = actions.Gate.Policy.Group?.Trim();
        return !string.IsNullOrEmpty(configured) &&
               (string.Equals(configured, group.Details.Summary.SamAccountName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(configured, group.Entry.DistinguishedName, StringComparison.OrdinalIgnoreCase));
    }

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
