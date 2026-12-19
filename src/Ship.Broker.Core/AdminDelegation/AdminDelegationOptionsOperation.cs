using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// <see cref="AdminDelegationOperations.Options"/>: what the Delegate control wizard offers on an OU. Refuses where SHIP
/// doesn't delegate (anything but an OU, critical OUs, OUs with something critical inside) and when the policy turns it off.
/// </summary>
public sealed class AdminDelegationOptionsOperation(AdminDelegationActions actions) : IBrokerOperation
{
    private const string Action = "open delegate control";

    public string Name => AdminDelegationOperations.Options;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { ObjectGuid: not null } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var policy = actions.Policy;
        var (state, missing) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
        if (state is null)
        {
            return missing!;
        }

        if (!policy.AllowDelegation)
        {
            return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.DelegationDisabled, "Delegate control is turned off on this broker.", "delegation is turned off in the policy");
        }

        if (AdminDelegationActions.TargetProblem(state) is { } problem)
        {
            return actions.Refuse(request, admin, Action, state, AdminErrorCodes.WrongKind, problem, "not an OU SHIP changes the permissions of");
        }

        var (inside, notes) = await actions.InsideAsync(admin, state, cancellationToken);
        if (inside is not null)
        {
            return actions.Refuse(request, admin, Action, state, inside);
        }

        var catalog = await actions.NamesAsync(admin, cancellationToken);
        var tasks = actions.Tasks.Select(task => new AdminDelegationTask(
            task.Key, task.Name, task.Description, DelegationRules.TaskEntries(task, SecurityIdentifiers.Everyone, catalog).Unavailable, task.Warning)).ToList();
        if (actions.HelpdeskTask() is { Task: null, Unavailable: { } off })
        {
            tasks.Insert(0, new AdminDelegationTask(DelegationTasks.HelpdeskKey, "Helpdesk", "Exactly what SHIP's helpdesk does as the helpdesk user.", off));
        }

        if (actions.FamilyTask() is { Task: null, Unavailable: { } familyOff })
        {
            tasks.Insert(0, new AdminDelegationTask(DelegationTasks.FamilyKey, "Family", "Exactly what parents do from My family, as the parent.", familyOff));
        }
        var custom = policy.AllowCustomPermissions;
        List<AdminDelegationChoice> appliesTo =
        [
            new("this-and-descendants", "This object and all descendant objects"),
            new("descendants", "All descendant objects"),
            .. DelegationRules.CustomClasses.Where(name => catalog.Class(name) is not null).Select(name => new AdminDelegationChoice($"class:{name}", $"Descendant {name} objects")),
        ];
        var rights = catalog.Rights
            .Where(right => right.IsExtendedRight || right.IsValidatedWrite)
            .Select(right => right.IsExtendedRight
                ? new AdminDelegationChoice($"right:{right.Name}", right.DisplayName,
                    DelegationRules.ReplicationRights.Contains(right.Id) ? "Lets them read every password hash in the domain (DCSync)." : null)
                : new AdminDelegationChoice($"validated:{right.Name}", AccessRights.ValidatedWrite(right.DisplayName)))
            .OrderBy(choice => choice.Label, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        return BrokerResponse.Ok(request.Id, new AdminDelegationOptions(
            state.Details.Summary,
            tasks,
            custom,
            custom ? appliesTo : [],
            custom ? [.. DelegationRules.GeneralRights.Select(right => new AdminDelegationChoice(right.Key, right.Label, right.Warning))] : [],
            custom ? rights : [],
            policy.AllowBroadTrustees,
            policy.MaxEntriesPerChange,
            notes));
    }
}
