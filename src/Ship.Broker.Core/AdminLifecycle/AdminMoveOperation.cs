using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.Move"/>: moves objects into an OU or container, as the admin, each with one modify DN.
/// The destination and every object are read and checked first. Objects SHIP never changes, objects protected from accidental
/// deletion (which Active Directory won't move either) and objects that can't go there are reported and left where they
/// are; the rest move. Moving the admin's own account needs their confirmation. The rules for each object and the move
/// itself are <see cref="AdminMoves"/>, which the Move bulk action uses too.
/// </summary>
public sealed class AdminMoveOperation(AdminLifecycleActions actions, AdminMoves moves) : IDirectoryWriteOperation
{
    private const string Action = "move";

    public string Name => AdminLifecycleOperations.Move;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminMoveRequest>(request, out var input) || input.Targets is not { Count: > 0 and <= AdminMoveRequest.MaxTargets } ||
            AdminTarget.Parse(input.Destination) is not { } destinationTarget || Targets(input.Targets) is not { } targets)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var maxObjects = moves.MaxObjects;
        var (destination, missing) = await actions.ReadAsync(request, admin, destinationTarget, Action, cancellationToken);
        if (destination is null)
        {
            return missing!;
        }

        if (AdminLifecycleText.DestinationProblem(destination) is { } badDestination)
        {
            return actions.Refuse(request, admin, Action, destination, AdminErrorCodes.WrongKind, badDestination, "not a place objects can be moved to");
        }

        var outcomes = new List<AdminLifecycleOutcome>();
        var found = new List<AdminObjectState>();
        foreach (var target in targets)
        {
            if (await actions.Objects.ReadAsync(admin.Account, target, cancellationToken) is { } state)
            {
                if (found.TrueForAll(other => other.Id != state.Id))
                {
                    found.Add(state);
                }
            }
            else
            {
                actions.Refused(admin, Action, target.ToString(), "no such object, or not visible to the admin");
                outcomes.Add(new AdminLifecycleOutcome(target.ObjectGuid ?? Guid.Empty, target.ToString(), false, AdminErrorCodes.NotFound, "It doesn't exist, or you can't see it."));
            }
        }

        var where = AdminLifecycleActions.Label(destination);
        if (found.Count > maxObjects)
        {
            return actions.Refuse(request, admin, Action, where, AdminLifecycleErrorCodes.TooMany,
                $"Move at most {maxObjects} objects at once.", $"{found.Count} objects, more than MaxBulkMove ({maxObjects})");
        }

        // An OU moves with everything inside it, so what's inside counts as much as the OU itself.
        var inside = new Dictionary<Guid, AdminLifecycleActions.InsideRule>();
        foreach (var state in found)
        {
            inside[state.Id] = await moves.InsideAsync(admin, state, cancellationToken);
        }

        if (found.Any(state => state.Details.Summary.IsProtected || inside[state.Id].NeedsRecentSignIn) && !actions.Gate.HasStrictRecentSignIn(admin))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, where, code, message, reason + " (protected objects among them or inside them)");
        }

        if (!actions.Gate.HasStrictRecentSignIn(admin))
        {
            foreach (var state in found)
            {
                if (await moves.TouchesAppAccountsAsync(state, destination, cancellationToken))
                {
                    var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
                    return actions.Refuse(request, admin, Action, where, code, message, reason + " (into or out of the app accounts OU)");
                }
            }
        }

        if (!input.ConfirmSelf && found.FirstOrDefault(state => AdminMoves.IsOrHoldsAdmin(state, admin) || inside[state.Id].HoldsAdmin) is { } self)
        {
            return actions.Refuse(request, admin, Action, self, AdminLifecycleErrorCodes.SelfMoveUnconfirmed,
                "This includes your own account. Moving it can change which group policies and delegated permissions apply to you, including the ones that let you manage the directory. Confirm to move it anyway.",
                "moving the admin's own account wasn't confirmed");
        }

        foreach (var state in found)
        {
            // Each object's events name it and where it goes, not the other objects moving with it.
            using var focus = AuditScope.Focus([(state.Id, state.Details.Sid), (destination.Id, destination.Details.Sid)]);
            outcomes.Add(await MoveAsync(admin, state, inside[state.Id], destination, cancellationToken));
        }

        return BrokerResponse.Ok(request.Id, new AdminLifecycleResult(outcomes));
    }

    private async Task<AdminLifecycleOutcome> MoveAsync(
        AdminSession admin, AdminObjectState state, AdminLifecycleActions.InsideRule inside, AdminObjectState destination, CancellationToken cancellationToken)
    {
        var (skip, alreadyThere) = await moves.CheckAsync(admin, state, inside, destination, cancellationToken);
        if (skip is { } refused)
        {
            return actions.Skipped(admin, Action, state, refused.Code, refused.Message, refused.Reason);
        }

        if (alreadyThere)
        {
            return new AdminLifecycleOutcome(state.Id, state.Details.Summary.Name, true);
        }

        var outcome = await moves.MoveAsync(admin, state, destination, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            var (code, message, reason) = AdminLifecycleActions.Describe(outcome);
            if (outcome == AdminChangeOutcome.NameTaken)
            {
                message = "Something with the same name is already there. Rename one of them first.";
            }

            return actions.Skipped(admin, Action, state, code, message, reason);
        }

        return new AdminLifecycleOutcome(state.Id, state.Details.Summary.Name, true);
    }

    private static List<AdminTarget>? Targets(IReadOnlyList<string> values)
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
