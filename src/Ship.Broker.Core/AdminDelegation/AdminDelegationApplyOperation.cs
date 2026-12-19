using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// <see cref="AdminDelegationOperations.Apply"/>: adds a delegation's entries to the OU's permissions, as the admin, after a
/// recent sign-in. The plan is worked out again from a fresh read with every rule, and must be the one the admin reviewed;
/// the warnings must have been confirmed. The OU's DACL is read, changed and written back only if it's still what was read
/// (otherwise everything is read and checked again, up to <see cref="AdminDelegationActions.MaxAttempts"/> times).
/// </summary>
public sealed class AdminDelegationApplyOperation(AdminDelegationActions actions, AdminDelegationPlanner planner) : IDirectoryWriteOperation
{
    private const string Action = "delegate control";

    public string Name => AdminDelegationOperations.Apply;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminDelegationRequest>(request, out var input) || !AdminDelegationPlanner.IsValid(input) || input.Plan is null ||
            AdminDelegationPlanner.CheckTarget(request, input) is not null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        AdminDelegationPlanner.Plan? plan = null;
        var unverified = false;
        for (var attempt = 1; attempt <= AdminDelegationActions.MaxAttempts; attempt++)
        {
            (plan, var refused) = await planner.PlanAsync(request, admin, input, Action, cancellationToken);
            if (plan is null)
            {
                return refused!;
            }

            var state = plan.State;
            if (actions.RecentSignIn(request, admin, state, Action) is { } stale)
            {
                return stale;
            }

            if (!string.Equals(plan.Token, input.Plan, StringComparison.OrdinalIgnoreCase))
            {
                return actions.Refuse(request, admin, Action, state, AdminErrorCodes.ChangedMeanwhile,
                    "What this would add changed since you reviewed it (someone you picked, or the settings, changed). Review it again.", "the plan differs from the one reviewed");
            }

            if (plan.Warnings.Count > 0 && !input.ConfirmWarnings)
            {
                return actions.Refuse(request, admin, Action, state, AdminDelegationErrorCodes.ConfirmationNeeded,
                    "This comes with warnings. Read them and confirm before applying.", "warnings not confirmed");
            }

            if (plan.ToAdd.Count == 0)
            {
                break;
            }

            var descriptor = plan.Descriptor.WithEntries(AdminDelegationPlanner.WithAdded(plan));
            var outcome = await actions.Directory.WriteDaclAsync(admin.Account, state.Id, plan.Descriptor, descriptor, cancellationToken);
            if (outcome is AdminChangeOutcome.Done or AdminChangeOutcome.Unverified)
            {
                // Written either way: a write whose read-back differs is recorded as made, never planned again (its
                // entries would then look like they were there already).
                unverified = outcome == AdminChangeOutcome.Unverified;
                break;
            }

            if (outcome != AdminChangeOutcome.Conflict || attempt == AdminDelegationActions.MaxAttempts)
            {
                return actions.Failed(request, admin, Action, state, outcome);
            }
        }

        actions.Delegated(admin, plan!.State, plan.Trustees, AdminDelegationPlanner.Describe(plan));
        if (unverified)
        {
            actions.Unverified(admin, plan.State, Action);
        }

        if (plan.Warnings.Count > 0 && plan.ToAdd.Count > 0)
        {
            actions.Risky(admin, plan.State, plan.Warnings);
        }

        if (plan.ToAdd.Count > 0)
        {
            return await actions.AfterWriteAsync(request, admin, plan.State, unverified, cancellationToken);
        }

        var (after, unreadable) = await actions.ReadSecurityAsync(request, admin, plan.State, Action, cancellationToken);
        return after is null ? unreadable! : BrokerResponse.Ok(request.Id, await actions.PermissionsAsync(admin, plan.State, after, cancellationToken));
    }
}
