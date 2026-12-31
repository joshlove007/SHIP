using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// <see cref="PasswordPolicyOperations.ChangeAppliesTo"/>: applies a fine-grained password policy to users and global
/// security groups (the only objects Active Directory applies one to), or stops applying it, in one LDAP modify of its
/// msDS-PSOAppliesTo as the admin. Every principal is read from the directory by objectGUID first and only the DNs read
/// there are written. SHIP never applies one to a critical object such as krbtgt, protected accounts and groups follow
/// the rules for those, and a change that would make the admin's own password expire at once is refused
/// (<see cref="PasswordPolicySelfGuard"/>).
/// </summary>
public sealed class PasswordPolicyAppliesToOperation(PasswordSettingsObjects policies, PasswordPolicySelfGuard selfGuard) : IDirectoryWriteOperation
{
    public string Name => PasswordPolicyOperations.ChangeAppliesTo;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordSettingsAppliesToRequest>(request, out var input) || AdminTarget.Parse(input.Target)?.ObjectGuid is not { } id ||
            input.Principals is not { Count: > 0 and <= PasswordSettingsAppliesToRequest.MaxPrincipals } || Parse(input.Principals) is not { } targets)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = input.Add ? "apply" : "stop applying";
        var (admin, refusal) = await policies.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (policies.Objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        if (await policies.ReadAsync(admin.Account, id, cancellationToken) is not { } pso)
        {
            return policies.Refuse(request, admin, action, id.ToString("D"), AdminErrorCodes.NotFound,
                "That password policy doesn't exist anymore, or you can't see it.", "no such password policy, or not visible to the admin");
        }

        if (policies.CheckChange(request, admin, action, pso.Label) is { } refused)
        {
            return refused;
        }

        if (policies.CheckAttributes(request, admin, action, pso.Label, [PasswordSettingsText.AppliesTo]) is { } blocked)
        {
            return blocked;
        }

        // Check everything before changing anything.
        var principals = new List<AdminObjectState>();
        foreach (var target in targets)
        {
            if (await policies.Objects.ReadAsync(admin.Account, target, cancellationToken) is not { } principal)
            {
                return policies.Refuse(request, admin, action, pso.Label, AdminErrorCodes.NotFound,
                    "One of the users or groups doesn't exist, or you can't see it.", $"{target} doesn't exist or isn't visible to the admin");
            }

            var summary = principal.Details.Summary;
            if (input.Add && !CanApply(principal))
            {
                return policies.Refuse(request, admin, action, pso.Label, PasswordPolicyErrorCodes.NotApplicable,
                    $"A password policy only applies to users and global security groups, and {summary.Name} isn't one.", $"{principal.Label} isn't a user or a global security group");
            }

            if (principal.Details.IsCritical)
            {
                return policies.Refuse(request, admin, action, pso.Label, AdminErrorCodes.ProtectedAccount,
                    $"SHIP never changes the password policy of {summary.Name}. It's critical to the domain.", $"{principal.Label} is a critical object");
            }

            if (policies.CheckProtected(request, admin, action, pso, summary.IsProtected) is { } protectedRefusal)
            {
                return protectedRefusal;
            }

            // Applying a policy to the admin's own account or a SHIP admin's (or taking it off) is a change to it.
            if ((AdminSelfChanges.IsSelf(admin, summary.Kind, summary.Id, principal.Details.Sid) ||
                    await policies.Gate.StaleForAdminAccountAsync(admin, summary.Kind, principal.Details.Sid, cancellationToken)) &&
                policies.CheckFreshSignIn(request, admin, action, pso.Label) is { } stale)
            {
                return stale;
            }

            principals.Add(principal);
        }

        if (await selfGuard.CheckAppliesToAsync(admin, pso, [.. principals.Select(principal => principal.Details.Summary.Id)], input.Add, cancellationToken) is { } self)
        {
            return policies.Refuse(request, admin, action, pso.Label, self.Code, self.Message, self.Reason);
        }

        var dns = principals.Select(principal => Encoding.UTF8.GetBytes(principal.Entry.DistinguishedName)).ToList();
        var modification = new AdminModification(PasswordSettingsText.AppliesTo, input.Add ? [] : dns, input.Add ? dns : []);
        var outcome = await policies.Objects.Directory.ModifyAsync(admin.Account, pso.Id, [modification], permissive: true, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            return policies.Failed(request, admin, action, pso.Label, outcome);
        }

        policies.AppliesToChanged(admin, pso, input.Add, principals.Select(principal => principal.Label));
        return await policies.ReadAsync(admin.Account, id, cancellationToken) is { } updated
            ? BrokerResponse.Ok(request.Id, await policies.DetailsAsync(admin.Account, updated, cancellationToken))
            : AdminActions.NotFound(request);
    }

    /// <summary>A user (not a computer or contact), or a global security group: what msDS-PSOAppliesTo takes.</summary>
    private static bool CanApply(AdminObjectState principal) => principal.Details.Summary.Kind switch
    {
        AdminObjectKind.User => true,
        AdminObjectKind.Group => principal.Details.Group is { Scope: AdminGroupScope.Global, IsSecurity: true },
        _ => false,
    };

    private static List<AdminTarget>? Parse(IReadOnlyList<string> values)
    {
        var targets = new List<AdminTarget>();
        foreach (var value in values)
        {
            if (AdminTarget.Parse(value) is not { ObjectGuid: not null } target)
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
