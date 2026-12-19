using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// <see cref="AdminDelegationOperations.EffectiveAccess"/>: an estimate of what a user, group or computer may do on an
/// object (<see cref="EffectiveAccess"/>), from the object's permissions and the principal's groups, both read as the admin.
/// Changes nothing; recorded (event 7535) since it shows what an account could do.
/// </summary>
public sealed class AdminEffectiveAccessOperation(AdminDelegationActions actions) : IBrokerOperation
{
    private const string Action = "estimate effective access";

    public string Name => AdminDelegationOperations.EffectiveAccess;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminEffectiveAccessRequest>(request, out var input) ||
            AdminTarget.Parse(input.Target) is not { ObjectGuid: not null } target || AdminTarget.Parse(input.Principal) is not { ObjectGuid: not null } principalTarget)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (state, missing) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
        if (state is null)
        {
            return missing!;
        }

        var (principal, gone) = await actions.ReadAsync(request, admin, principalTarget, Action, cancellationToken);
        if (principal is null)
        {
            return gone!;
        }

        var summary = principal.Details.Summary;
        if (summary.Kind is not (AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Computer or AdminObjectKind.ServiceAccount) ||
            SecurityIdentifiers.Canonical(principal.Details.Sid) is not { } sid)
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.WrongKind, "Pick a user, group or computer.", $"{principal.Label} isn't a security principal");
        }

        var (descriptor, unreadable) = await actions.ReadSecurityAsync(request, admin, state, Action, cancellationToken);
        if (descriptor is null)
        {
            return unreadable!;
        }

        if (await actions.Directory.ReadTokenGroupsAsync(admin.Account, principal.Id, cancellationToken) is not { } groups)
        {
            return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.PermissionsUnreadable,
                $"You can't read which groups {summary.Name} is in (tokenGroups), so SHIP can't estimate it.", $"tokenGroups of {principal.Label} unreadable");
        }

        var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { sid, SecurityIdentifiers.Everyone, SecurityIdentifiers.AuthenticatedUsers };
        sids.UnionWith(groups.Select(SecurityIdentifiers.Canonical).OfType<string>());
        // AD puts the object's own SID in place of SELF, so SELF entries apply to the object itself and, on a group, to its members.
        if (principal.Id == state.Id || (SecurityIdentifiers.Canonical(state.Details.Sid) is { } targetSid && sids.Contains(targetSid)))
        {
            sids.Add(SecurityIdentifiers.PrincipalSelf);
        }

        var catalog = await actions.NamesAsync(admin, cancellationToken);
        var decisions = EffectiveAccess.Evaluate(descriptor, sids, state.Details.Summary.Kind, catalog);
        var named = await actions.NameAsync(admin, decisions.Select(item => item.Because?.Sid).OfType<string>(), cancellationToken);
        var trustee = new AdminTrustee(sid, summary.SamAccountName ?? summary.Name, summary.Id, summary.Kind, SecurityIdentifiers.IsBroad(sid), SecurityIdentifiers.IsPrivileged(sid));
        actions.Estimated(admin, state, principal);
        return BrokerResponse.Ok(request.Id, new AdminEffectiveAccess(
            state.Details.Summary,
            trustee,
            [.. decisions.Select(item => new AdminEffectiveRight(item.Name, item.Decision, Because(item.Because, item.ByOwnership, named, catalog)))],
            groups.Count));
    }

    private static string? Because(AccessEntry? entry, bool byOwnership, IReadOnlyDictionary<string, AdminTrustee> named, AccessNameCatalog catalog)
    {
        if (byOwnership)
        {
            return "As the owner.";
        }

        if (entry is null)
        {
            return null;
        }

        var who = named.TryGetValue(entry.Sid, out var trustee) ? trustee.Name : entry.Sid;
        return $"{(entry.IsDeny ? "Denied" : "Allowed")} for {who}: {string.Join(", ", AccessRights.Describe(entry.Mask, entry.ObjectType, catalog))}{(entry.IsInherited ? " (inherited)" : null)}.";
    }
}
