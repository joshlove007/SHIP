using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.Move"/>: moves objects into an OU or container, as the admin, each with one modify DN.
/// The destination and every object are read and checked first. Objects SHIP never changes, objects protected from accidental
/// deletion (which Active Directory won't move either) and objects that can't go there are reported and left where they
/// are; the rest move. Moving the admin's own account needs their confirmation.
/// </summary>
public sealed class AdminMoveOperation(AdminLifecycleActions actions) : IBrokerOperation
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

        var policy = actions.Policy;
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
        if (found.Count > policy.MaxBulkMove)
        {
            return actions.Refuse(request, admin, Action, where, AdminLifecycleErrorCodes.TooMany,
                $"Move at most {policy.MaxBulkMove} objects at once.", $"{found.Count} objects, more than MaxBulkMove ({policy.MaxBulkMove})");
        }

        // An OU moves with everything inside it, so what's inside counts as much as the OU itself.
        var inside = new Dictionary<Guid, AdminLifecycleActions.InsideRule>();
        foreach (var state in found)
        {
            inside[state.Id] = await actions.PlaceProblemAsync(admin, state, cancellationToken) is null
                ? await actions.InsideRuleAsync(admin, state, cancellationToken)
                : new AdminLifecycleActions.InsideRule(null, false, false);
        }

        if (found.Any(state => state.Details.Summary.IsProtected || inside[state.Id].NeedsRecentSignIn) && !actions.Gate.HasRecentSignIn(admin))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, where, code, message, reason + " (protected objects among them or inside them)");
        }

        if (!input.ConfirmSelf && found.FirstOrDefault(state => IsOrHoldsAdmin(state, admin) || inside[state.Id].HoldsAdmin) is { } self)
        {
            return actions.Refuse(request, admin, Action, self, AdminLifecycleErrorCodes.SelfMoveUnconfirmed,
                "This includes your own account. Moving it can change which group policies and delegated permissions apply to you, including the ones that let you manage the directory. Confirm to move it anyway.",
                "moving the admin's own account wasn't confirmed");
        }

        foreach (var state in found)
        {
            outcomes.Add(await MoveAsync(admin, state, inside[state.Id], destination, cancellationToken));
        }

        return BrokerResponse.Ok(request.Id, new AdminLifecycleResult(outcomes));
    }

    private async Task<AdminLifecycleOutcome> MoveAsync(
        AdminSession admin, AdminObjectState state, AdminLifecycleActions.InsideRule inside, AdminObjectState destination, CancellationToken cancellationToken)
    {
        var dn = state.Entry.DistinguishedName;
        var destinationDn = destination.Entry.DistinguishedName;
        if (actions.Rule(admin, state, needsRecentSignIn: false) is { } refused)
        {
            return actions.Skipped(admin, Action, state, refused.Code, refused.Message, refused.Reason);
        }

        if (await actions.PlaceProblemAsync(admin, state, cancellationToken) is { } elsewhere)
        {
            return actions.Skipped(admin, Action, state, AdminErrorCodes.WrongKind, elsewhere, "not in the domain partition");
        }

        if (!AdminLifecycleText.IsLifecycleKind(state.Details.Summary.Kind) || AdminLifecycleText.IsInSystemArea(dn))
        {
            return actions.Skipped(admin, Action, state, AdminErrorCodes.WrongKind, "SHIP doesn't move this kind of object.", "not something SHIP moves");
        }

        if (inside.Refusal is { } insideRefused)
        {
            return actions.Skipped(admin, Action, state, insideRefused.Code, insideRefused.Message, insideRefused.Reason);
        }

        if (actions.MovesAdminGroup(state))
        {
            return actions.Skipped(admin, Action, state, AdminErrorCodes.SelfAction,
                "The broker policy finds the admin group by its distinguished name, so moving it would lock every admin out of the console. Change the admin group in Settings first.",
                "it would change the DN Admin:Group uses");
        }

        if (AdminLifecycleText.IsAtOrUnder(destinationDn, dn))
        {
            return actions.Skipped(admin, Action, state, BrokerErrorCodes.InvalidRequest, "An OU or container can't go inside itself.", "the destination is inside it");
        }

        if (string.Equals(AdminLifecycleText.Parent(dn), destinationDn, StringComparison.OrdinalIgnoreCase))
        {
            return new AdminLifecycleOutcome(state.Id, state.Details.Summary.Name, true);
        }

        if (await actions.Objects.Directory.IsProtectedFromDeletionAsync(admin.Account, state.Id, cancellationToken) == true)
        {
            return actions.Skipped(admin, Action, state, AdminLifecycleErrorCodes.ProtectedFromDeletion,
                "It's protected from accidental deletion, which stops moves too. Clear that on its page first if it should move.", "protected from accidental deletion");
        }

        var rdn = Ship.Broker.Core.Admin.AdminDirectoryText.SplitRdns(dn)[0];
        var outcome = await actions.Directory.MoveAsync(admin.Account, state.Id, rdn, destinationDn, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            var (code, message, reason) = AdminLifecycleActions.Describe(outcome);
            if (outcome == AdminChangeOutcome.NameTaken)
            {
                message = "Something with the same name is already there. Rename one of them first.";
            }

            return actions.Skipped(admin, Action, state, code, message, reason);
        }

        actions.Done(admin, Action, AdminLifecycleActions.Label(state), $"moved to {destinationDn}");
        return new AdminLifecycleOutcome(state.Id, state.Details.Summary.Name, true);
    }

    /// <summary>The admin's own account, or an OU or container it's in.</summary>
    internal static bool IsOrHoldsAdmin(AdminObjectState state, AdminSession admin) =>
        string.Equals(state.Details.Sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase) ||
        (AdminObjectText.IsContainer(state.Details.Summary.Kind) && AdminLifecycleText.IsAtOrUnder(admin.Account.DistinguishedName, state.Entry.DistinguishedName));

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
