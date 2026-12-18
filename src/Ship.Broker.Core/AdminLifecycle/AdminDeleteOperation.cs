using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.Delete"/>, as the admin. The object is checked again exactly as the preview checks it,
/// the typed name must match, and an OU with objects inside needs <see cref="AdminDeleteRequest.Subtree"/> and the count the
/// admin confirmed to match what's inside now. Deleting protected accounts and deleting what's inside an OU need a recent
/// sign-in.
/// </summary>
public sealed class AdminDeleteOperation(AdminLifecycleActions actions, AdminDeletions deletions, AdminAccountLocks locks) : IBrokerOperation
{
    private const string Action = "delete";
    private const int MaxConfirmLength = 256;

    public string Name => AdminLifecycleOperations.Delete;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminDeleteRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target ||
            input.ConfirmText is not { Length: <= MaxConfirmLength } || input.ConfirmChildCount is < 0)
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

        // Deleting a group (or what holds one) is checked and done under the admin-group lock and the admin's routes lock
        // (AdminAccountLocks.EnterAdminGroupAsync), like removing a membership, and never while another admin changes Admin:Group.
        using var held = state.Details.Summary.Kind == AdminObjectKind.Group || AdminObjectText.IsContainer(state.Details.Summary.Kind)
            ? await locks.EnterAdminGroupAsync(admin, cancellationToken)
            : null;
        var plan = await deletions.PlanAsync(admin, state, actions.Policy, cancellationToken);
        var (preview, blocker) = plan;
        if (blocker is { } blocked)
        {
            return actions.Refuse(request, admin, Action, state, blocked.Code, blocked.Message, blocked.Reason);
        }

        if (!string.Equals(input.ConfirmText.Trim(), preview.ConfirmText, StringComparison.OrdinalIgnoreCase))
        {
            return actions.Refuse(request, admin, Action, state, AdminLifecycleErrorCodes.ConfirmationMismatch,
                $"Type {preview.ConfirmText} exactly to confirm.", "the typed name doesn't match");
        }

        var children = preview.ChildCount ?? 0;
        if (children > 0 && !input.Subtree)
        {
            return actions.Refuse(request, admin, Action, state, AdminLifecycleErrorCodes.NotEmpty,
                $"It isn't empty: {Objects(children)} inside. Choose to delete what's inside too, or move it out first.", "not empty, and deleting what's inside wasn't asked for");
        }

        if (children > 0 && input.ConfirmChildCount != children)
        {
            return actions.Refuse(request, admin, Action, state, AdminLifecycleErrorCodes.ConfirmationMismatch,
                $"What's inside changed since you looked: there {(children == 1 ? "is" : "are")} {Objects(children)} inside now. Check again before deleting.",
                $"confirmed {input.ConfirmChildCount?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "no"} objects inside, but there are {children}");
        }

        if (preview.NeedsRecentSignIn && !actions.Gate.HasRecentSignIn(admin))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, state, code, message, reason);
        }

        // A tree delete removes whatever is inside when it runs: just before it, what's inside must still be exactly what was
        // checked (moves through SHIP wait for the same lock; this catches changes made elsewhere meanwhile).
        if (plan.InsideCount > 0 || AdminObjectText.IsContainer(state.Details.Summary.Kind))
        {
            var now = await actions.InsideAsync(admin, state, AdminLifecycleActions.EverythingInside, actions.Policy.MaxSubtreeDelete, cancellationToken);
            if (now.Truncated || now.Count != plan.InsideCount || !now.Ids.SetEquals(plan.Inside))
            {
                return actions.Refuse(request, admin, Action, state, AdminLifecycleErrorCodes.ConfirmationMismatch,
                    "What's inside changed while it was being deleted, so nothing was deleted. Check again before deleting.",
                    "what's inside changed between the checks and the delete");
            }
        }

        var outcome = await actions.Directory.DeleteAsync(admin.Account, state.Id, subtree: children > 0, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            var (code, message, reason) = AdminLifecycleActions.Describe(outcome);
            if (children > 0)
            {
                message += " Some of what was inside may already be deleted; reload to see what's left.";
            }

            return actions.Refuse(request, admin, Action, state, code, message, reason);
        }

        actions.Done(admin, Action, AdminLifecycleActions.Label(state),
            (children > 0 ? $"deleted with {Objects(children)} inside" : "deleted") + preview.RecycleBinEnabled switch
            {
                true => "; the AD Recycle Bin can restore it",
                false => "; the AD Recycle Bin is off",
                null => string.Empty,
            });
        return BrokerResponse.Ok(request.Id, new AdminLifecycleResult([new AdminLifecycleOutcome(state.Id, state.Details.Summary.Name, true)]));
    }

    private static string Objects(int count) => count == 1 ? "1 object" : $"{count} objects";
}
