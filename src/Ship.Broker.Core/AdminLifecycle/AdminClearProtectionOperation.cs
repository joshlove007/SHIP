using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.ClearDeletionProtection"/>: clears "Protect object from accidental deletion", as the
/// admin, as a step of its own before a move or delete. It removes a safeguard, so it needs a recent sign-in, and it's audited
/// on its own. Returns the delete preview as it is afterwards.
/// </summary>
public sealed class AdminClearProtectionOperation(AdminLifecycleActions actions, AdminDeletions deletions) : IDirectoryWriteOperation
{
    private const string Action = "clear protection from accidental deletion";

    public string Name => AdminLifecycleOperations.ClearDeletionProtection;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        // Read before anything changes: if the section can't be used, the request is refused with nothing cleared.
        var policy = actions.Policy;
        var (state, missing) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
        if (state is null)
        {
            return missing!;
        }

        if (!AdminLifecycleText.IsLifecycleKind(state.Details.Summary.Kind) || AdminLifecycleText.IsInSystemArea(state.Entry.DistinguishedName))
        {
            return await actions.CheckAsync(request, admin, state, Action, needsRecentSignIn: false, cancellationToken) ??
                   actions.Refuse(request, admin, Action, state, AdminErrorCodes.WrongKind, "SHIP doesn't change this kind of object.", "not something SHIP moves or deletes");
        }

        if (await actions.CheckAsync(request, admin, state, Action, needsRecentSignIn: true, cancellationToken) is { } refused)
        {
            return refused;
        }

        var cleared = false;
        if (await actions.Objects.Directory.IsProtectedFromDeletionAsync(admin.Account, state.Id, cancellationToken) != false)
        {
            var outcome = await actions.Directory.ClearDeletionProtectionAsync(admin.Account, state.Id, cancellationToken);
            if (outcome == AdminChangeOutcome.Unsupported)
            {
                return Inherited(request, admin, state);
            }

            // Written but not read back (Unverified) is made: the check below reads what's there now.
            if (outcome is not (AdminChangeOutcome.Done or AdminChangeOutcome.Unverified))
            {
                return actions.Failed(request, admin, Action, state, outcome);
            }

            cleared = true;
        }

        // Once the protection is cleared, reading the object again failing mustn't report the change as not made.
        var recorded = false;
        try
        {
            if (cleared)
            {
                // Checked again: protection passed down from an OU above isn't the object's own, so clearing doesn't remove it.
                // Unreadable is neither: the change is recorded, never confirmed as making the object deletable.
                switch (await actions.Objects.Directory.IsProtectedFromDeletionAsync(admin.Account, state.Id, cancellationToken))
                {
                    case true:
                        actions.Done(admin, Action, AdminLifecycleActions.Label(state), "its own protection was removed, but it still inherits protection from above");
                        return Inherited(request, admin, state);
                    case null:
                        return SavedButUnreadable(request, admin, state);
                }

                actions.Done(admin, Action, AdminLifecycleActions.Label(state), "it can be moved and deleted now");
                recorded = true;
            }

            var plan = await deletions.PlanAsync(admin, state, policy, cancellationToken);
            return BrokerResponse.Ok(request.Id, plan.Preview);
        }
        catch (Exception ex) when (cleared && ex is not OperationCanceledException)
        {
            return recorded
                ? BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable, UnreadableMessage)
                : SavedButUnreadable(request, admin, state);
        }
    }

    private const string UnreadableMessage = "The protection was cleared, but SHIP couldn't read the object again. Reload to see what deleting it would take.";

    private BrokerResponse SavedButUnreadable(BrokerRequest request, AdminSession admin, AdminObjectState state)
    {
        actions.Done(admin, Action, AdminLifecycleActions.Label(state), "its own protection was removed, but SHIP couldn't read it again afterwards");
        return BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable, UnreadableMessage);
    }

    private BrokerResponse Inherited(BrokerRequest request, AdminSession admin, AdminObjectState state) =>
        actions.Refuse(request, admin, Action, state, AdminLifecycleErrorCodes.ProtectedFromDeletion,
            "This object is still protected from accidental deletion because it inherits that from an OU above it. Change it on that OU (in ADUC, the Everyone entry denying Delete on its Security tab) and try again.",
            "the protection is inherited from a parent");
}
