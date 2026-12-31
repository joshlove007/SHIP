using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>
/// <see cref="RecycleBinOperations.Restore"/>, as the admin. Every check of the preview runs again: the object, where it goes
/// (its last known parent, or an OU or container the admin chose, read as the admin) and, when it was in OUs deleted too and
/// the admin named exactly those (as the preview showed them), those OUs, restored first, outermost first. A new name is
/// checked like a rename. Every restore needs a recent sign-in, whatever the
/// policy asks for: it can put back memberships that make a SHIP admin, and SHIP can't always read them to tell. Each restore is recorded (event 7450).
/// </summary>
public sealed class RestoreOperation(RecycleBinActions actions, RestorePlans plans) : IDirectoryWriteOperation
{
    private const string Action = "restore";

    public string Name => RecycleBinOperations.Restore;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminRestoreRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { ObjectGuid: { } id })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        Guid? destinationId = null;
        if (input.Destination is not null)
        {
            if (AdminTarget.Parse(input.Destination) is not { ObjectGuid: { } chosen })
            {
                return BrokerRequests.InvalidRequest(request);
            }

            destinationId = chosen;
        }

        string? newName = null;
        if (input.NewName is not null && (newName = AdminLifecycleText.CommonName(input.NewName)) is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var confirmedParents = new List<Guid>();
        if (input.RestoreParents is { } named)
        {
            if (destinationId is not null || named.Count > RecycleBinText.MaxDeletedParents)
            {
                return BrokerRequests.InvalidRequest(request);
            }

            foreach (var parentId in named)
            {
                if (AdminTarget.Parse(parentId) is not { ObjectGuid: { } guid })
                {
                    return BrokerRequests.InvalidRequest(request);
                }

                confirmedParents.Add(guid);
            }
        }

        var (admin, refusal) = await actions.EnterRecycleBinAsync(request, input.Session, Action, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (await actions.ReadDeletedAsync(admin, id, cancellationToken) is not { } target)
        {
            return actions.Refuse(request, admin, Action, id.ToString("D"), AdminErrorCodes.NotFound,
                "That deleted object doesn't exist anymore, or you can't see it.", "no such deleted object, or not visible to the admin");
        }

        // Named first in every event, ahead of the deleted OUs it was in and where it goes.
        Operations.AuditScope.AddPrimaryTarget(target.Item.Id, AdminObjectText.SidText(target.Entry.Bytes("objectSid")));
        var plan = await plans.PlanAsync(admin, target, cancellationToken);
        target = plan.Target;
        if (plan.Blocker is { } blocked)
        {
            return actions.Refuse(request, admin, Action, target.Label, blocked.Code, blocked.Message, blocked.Reason);
        }

        var name = newName ?? AdminLifecycleText.CommonName(target.Item.Name);
        if (name is null)
        {
            return actions.Refuse(request, admin, Action, target.Label, AdminErrorCodes.InvalidValue,
                "Its old name can't be used as it is. Give it a new name.", "the last known name isn't a usable name");
        }

        AdminObjectState parent;
        IReadOnlyList<DeletedObject> deletedParents;
        if (destinationId is { } destination)
        {
            if (await actions.Objects.ReadAsync(admin.Account, AdminTarget.FromGuid(destination), cancellationToken) is not { } chosen)
            {
                return actions.Refuse(request, admin, Action, target.Label, AdminErrorCodes.NotFound,
                    "The OU or container you chose doesn't exist anymore, or you can't see it.", "the chosen destination doesn't exist or isn't visible to the admin");
            }

            if (RestorePlans.DestinationProblem(chosen) is { } problem)
            {
                return actions.Refuse(request, admin, Action, target.Label, AdminErrorCodes.WrongKind, problem, $"can't restore into {chosen.Entry.DistinguishedName}");
            }

            (parent, deletedParents) = (chosen, []);
        }
        else if (plan.ParentProblem is { } problem)
        {
            return actions.Refuse(request, admin, Action, target.Label, RecycleBinErrorCodes.ParentUnavailable, problem, "its last known parent can't be used");
        }
        else if (plan.DeletedParents.Count > 0 && input.RestoreParents is null)
        {
            return actions.Refuse(request, admin, Action, target.Label, RecycleBinErrorCodes.ParentDeleted,
                $"The OU it was in was deleted too. Restore {string.Join(", then ", plan.DeletedParents.Select(deleted => deleted.Item.Name))} first, or choose where it goes.",
                "its last known parent is deleted too, and restoring it wasn't asked for");
        }
        else if (!plan.DeletedParents.Select(deleted => deleted.Item.Id).SequenceEqual(confirmedParents))
        {
            // Only the OUs the admin was shown come back: another admin may have deleted (or restored) one since.
            return actions.Refuse(request, admin, Action, target.Label, RecycleBinErrorCodes.ParentDeleted,
                "What it was in changed since you looked. Check where it goes again.", "the deleted OUs it was in aren't the ones the admin confirmed");
        }
        else
        {
            (parent, deletedParents) = (plan.Parent!, plan.DeletedParents);
        }

        if (!actions.Gate.HasStrictRecentSignIn(admin))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, Action, target.Label, code, message, reason);
        }

        var outcomes = new List<AdminLifecycleOutcome>();
        var parentDn = parent.Entry.DistinguishedName;
        foreach (var deleted in deletedParents)
        {
            var dn = $"{AdminLifecycleText.Rdn(RecycleBinText.RdnType(deleted.Item.Kind), deleted.Item.Name)},{parentDn}";
            var outcome = await actions.Directory.RestoreAsync(admin.Account, deleted.Item.Id, dn, cancellationToken);
            if (outcome != AdminChangeOutcome.Done)
            {
                return Stopped(request, admin, target, deleted, outcome, outcomes);
            }

            actions.Restored(admin, deleted.Label, $"to {dn}, before {target.Label}");
            outcomes.Add(new AdminLifecycleOutcome(deleted.Item.Id, deleted.Item.Name, true));
            parentDn = dn;
        }

        var newDn = $"{AdminLifecycleText.Rdn(RecycleBinText.RdnType(target.Item.Kind), name)},{parentDn}";
        var restored = await actions.Directory.RestoreAsync(admin.Account, target.Item.Id, newDn, cancellationToken);
        if (restored != AdminChangeOutcome.Done)
        {
            return Stopped(request, admin, target, target, restored, outcomes);
        }

        outcomes.Add(new AdminLifecycleOutcome(target.Item.Id, name, true));
        AdminObjectState? now;
        try
        {
            now = await actions.Objects.ReadAsync(admin.Account, AdminTarget.FromGuid(target.Item.Id), cancellationToken);
        }
        catch (Exception)
        {
            // It's restored either way (even when the request was canceled meanwhile): the audit and the answer still say so,
            // and the portal reads it again itself.
            now = null;
        }

        actions.Restored(admin, target.Label, $"to {newDn}" +
            (string.Equals(name, target.Item.Name, StringComparison.Ordinal) ? string.Empty : $" (renamed from {target.Item.Name})") +
            now?.Details.Summary.Enabled switch
            {
                true => "; the account is enabled",
                false => "; the account is disabled",
                null => string.Empty,
            });
        return BrokerResponse.Ok(request.Id, new AdminRestoreResult(outcomes, now?.Details.Summary));
    }

    // A restore that didn't go through: refused as a whole when nothing was restored yet, otherwise reported with what was.
    private BrokerResponse Stopped(
        BrokerRequest request, AdminSession admin, DeletedObject target, DeletedObject failed, AdminChangeOutcome outcome, List<AdminLifecycleOutcome> outcomes)
    {
        var (code, message, reason) = RecycleBinActions.Describe(outcome);
        if (outcomes.Count == 0)
        {
            return actions.Refuse(request, admin, Action, failed.Label, code, message, reason);
        }

        actions.Refused(admin, Action, failed.Label, reason);
        actions.Partial(admin, target.Label, $"{outcomes.Count} of the OUs it was in were restored, then {failed.Item.Name} wasn't ({reason})");
        outcomes.Add(new AdminLifecycleOutcome(failed.Item.Id, failed.Item.Name, false, code, message));
        if (failed != target)
        {
            outcomes.Add(new AdminLifecycleOutcome(target.Item.Id, target.Item.Name, false, code, "Not restored, because an OU it goes into wasn't."));
        }

        return BrokerResponse.Ok(request.Id, new AdminRestoreResult(outcomes, null));
    }
}
