using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Notifications;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// What a bulk action does to each object, as the admin: the same rules as changing one object in the console (SHIP never
/// changes critical objects, protected ones follow <see cref="AdminPolicy.AllowProtectedAccounts"/>, admins can't disable
/// themselves or leave the admin group), what's already that way, and what Active Directory says the admin may write
/// (allowedAttributesEffective). The preview and the apply step check each object the same way, read fresh each time.
/// Moves follow the console's Move rules and code (<see cref="AdminMoves"/>), and expiring LAPS passwords the LAPS tab's
/// (<see cref="ILapsPasswordExpiry"/>). Every change applied, skipped or failed is audited (7361 to 7363, 7366), naming
/// attributes but never values.
/// </summary>
internal sealed partial class BulkActions(
    AdminGate gate,
    AdminObjects objects,
    AdminAttributeSheets sheets,
    IAdminDirectory users,
    AdminConsoleAccess consoleAccess,
    MustChangeMembers mustChange,
    AppAccountGuard appAccounts,
    AdminMoves moves,
    AdminDeletions deletions,
    AdminLifecycleActions lifecycle,
    AdminGroupRoutes routes,
    IEnumerable<ILapsPasswordExpiry> laps,
    SecurityNotices notices,
    Registration.PendingApprovalMark pendingMark,
    ILogger<BulkActions> logger)
{
    private const long AccountDisabled = 0x2;
    private const long LockedOutComputed = 0x10;
    private const int Attempts = 3;
    private const int ShownValueLength = 80;
    private const string NoteAttribute = "description";

    private readonly ILapsPasswordExpiry? _laps = laps.FirstOrDefault();

    private static IReadOnlyList<string> ReadAttributes => field ??=
        [.. AdminObjects.SummaryAttributes, "memberOf", "primaryGroupID", "lockoutTime", "msDS-User-Account-Control-Computed", "allowedAttributesEffective"];

    public bool LapsAvailable => _laps is not null;

    /// <summary>The most objects one plan may change with this action, beyond <see cref="QueriesPolicy.MaxBulkObjects"/>: moves follow Move's limit.</summary>
    public int? MaxChanges(AdminBulkAction action) => action == AdminBulkAction.Move ? moves.MaxObjects : null;

    /// <summary>
    /// Reads and checks what the action acts with (the group, the container, the attribute), as the admin. A refusal here
    /// refuses the whole action, before any object is looked at.
    /// </summary>
    public async Task<(BulkTarget? Target, (string Code, string Message, string Reason)? Refusal)> PrepareAsync(
        AdminSession admin, BulkRequest request, QueriesPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(policy);
        switch (request.Action)
        {
            case AdminBulkAction.Enable:
                return (new BulkTarget(request, "Enable"), null);
            case AdminBulkAction.Disable:
                return (new BulkTarget(request, "Disable"), null);
            case AdminBulkAction.Unlock:
                return (new BulkTarget(request, "Unlock"), null);
            case AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup:
                return await PrepareGroupAsync(admin, request, cancellationToken);
            case AdminBulkAction.Move:
                return await PrepareMoveAsync(admin, request, cancellationToken);
            case AdminBulkAction.SetAttribute or AdminBulkAction.AddNote:
                return PrepareAttribute(request, policy);
            case AdminBulkAction.Delete:
                return await PrepareDeleteAsync(admin, request, cancellationToken);
            default:
                return _laps is null
                    ? (null, (AdminQueryErrorCodes.ActionUnavailable, "Expiring LAPS passwords isn't available on this broker.", "LAPS isn't available"))
                    : (new BulkTarget(request, "Expire the LAPS password"), null);
        }
    }

    /// <summary>What the action would do to one object now. Nothing changes.</summary>
    public async Task<BulkEvaluation> EvaluateAsync(AdminSession admin, BulkTarget target, Guid id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        if (target.Request.Action is AdminBulkAction.SetAttribute or AdminBulkAction.AddNote)
        {
            return await EvaluateAttributeAsync(admin, target, id, cancellationToken);
        }

        if (await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(id), objects.Rules.Without(ReadAttributes), AdminObjects.MaxValues, cancellationToken) is not { } entry ||
            AdminObjects.ToSummary(entry) is not { } summary)
        {
            return Missing(id);
        }

        var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
        Operations.AuditScope.AddTarget(summary.Id, sid);
        var critical = AdminObjectText.IsCriticalObject(summary.Kind, entry.DistinguishedName, sid, summary.SamAccountName, entry.Number("userAccountControl"), DirectoryText.AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject")));
        if (Shared(target.Request.Action, summary, critical) is { } refused)
        {
            return refused;
        }

        var self = AdminSelfChanges.IsSelf(admin, summary.Kind, summary.Id, sid);
        var always = await AsksAlwaysAsync(admin, target, summary, sid, cancellationToken);
        return Guard(admin, always, await EvaluateReadAsync(admin, target, summary, entry, sid, self, cancellationToken));
    }

    // Protected accounts and groups, the admin's own account and adding to the admin group need a recent sign-in whatever
    // Admin:RequireFreshSignIn says, exactly as when they're changed one at a time.
    private async Task<bool> AsksAlwaysAsync(AdminSession admin, BulkTarget target, AdminObjectSummary summary, string? sid, CancellationToken cancellationToken) =>
        summary.IsProtected || target.Group?.Details.Summary.IsProtected == true || AdminSelfChanges.IsSelf(admin, summary.Kind, summary.Id, sid) ||
        await gate.StaleForAdminAccountAsync(admin, summary.Kind, sid, cancellationToken) ||
        (target.Request.Action == AdminBulkAction.AddToGroup && target.Group is { } group && !gate.HasStrictRecentSignIn(admin) &&
            await routes.AddsAdminsAsync(admin, group, cancellationToken));

    private BulkEvaluation Guard(AdminSession admin, bool always, BulkEvaluation evaluation) =>
        !always || evaluation.State != AdminBulkItemState.Change || gate.HasStrictRecentSignIn(admin)
            ? evaluation
            : new(evaluation.Id, evaluation.Name, evaluation.Kind, evaluation.Location, AdminBulkItemState.Skip,
                "It's protected (adminCount=1), in a protected group change, your own account, a SHIP admin's account, or being made a SHIP admin, so this needs a recent sign-in. Sign in again, then preview again.",
                AdminErrorCodes.ReauthenticationRequired);

    private async Task<BulkEvaluation> EvaluateReadAsync(
        AdminSession admin, BulkTarget target, AdminObjectSummary summary, AdminEntry entry, string? sid, bool self, CancellationToken cancellationToken)
    {
        var id = summary.Id;
        var effective = new HashSet<string>(entry.Texts("allowedAttributesEffective"), StringComparer.OrdinalIgnoreCase);
        BulkEvaluation Result(AdminBulkItemState state, string detail, string? code = null) =>
            new(summary.Id, summary.Name, summary.Kind, summary.Location, state, detail, code, entry);

        switch (target.Request.Action)
        {
            case AdminBulkAction.Enable or AdminBulkAction.Disable:
                var enable = target.Request.Action == AdminBulkAction.Enable;
                if (!enable && self)
                {
                    return Result(AdminBulkItemState.Skip, "You can't disable your own account.", AdminErrorCodes.SelfAction);
                }

                if (entry.Number("userAccountControl") is not { } flags)
                {
                    return Result(AdminBulkItemState.Skip, "You can't read its account flags.", AdminErrorCodes.AccessDenied);
                }

                if (((flags & AccountDisabled) == 0) == enable)
                {
                    return Result(AdminBulkItemState.NoChange, enable ? "It's already enabled." : "It's already disabled.");
                }

                return !effective.Contains("userAccountControl")
                    ? Result(AdminBulkItemState.Skip, "Active Directory doesn't let you change its account flags.", AdminErrorCodes.AccessDenied)
                    : Result(AdminBulkItemState.Change, enable ? "Will be enabled." : "Will be disabled.");

            case AdminBulkAction.Unlock:
                // When the policy hides both, whether it's locked can't be told; unlocking an account that isn't is harmless.
                var hidden = objects.Rules.NeverRead;
                var locked = entry.Number("msDS-User-Account-Control-Computed") is { } computed
                    ? (computed & LockedOutComputed) != 0
                    : DirectoryText.AccountAttributeText.LockoutTimeSaysLocked(entry.Text("lockoutTime")) || (hidden.Contains("lockoutTime") && hidden.Contains("msDS-User-Account-Control-Computed"));
                if (!locked)
                {
                    return Result(AdminBulkItemState.NoChange, "It isn't locked out.");
                }

                return !effective.Contains("lockoutTime")
                    ? Result(AdminBulkItemState.Skip, "Active Directory doesn't let you unlock it.", AdminErrorCodes.AccessDenied)
                    : Result(AdminBulkItemState.Change, "Will be unlocked.");

            case AdminBulkAction.RemoveFromGroup when (self || summary.Kind == AdminObjectKind.Group) &&
                                                      await routes.KeepsAdminAsync(admin, [new AdminGroupRoutes.Edge(summary.Id, target.Group!.Id)], null, cancellationToken) != true:
                return Result(AdminBulkItemState.Skip,
                    "Removing it could take you out of the group that runs the directory admin console (or SHIP can't tell that it wouldn't). Ask another admin.",
                    AdminErrorCodes.SelfAction);

            case AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup:
                return Membership(target, summary, entry, sid, self, Result);

            case AdminBulkAction.Move:
                return await EvaluateMoveAsync(admin, target.Container!, summary, cancellationToken);

            case AdminBulkAction.Delete:
                return await EvaluateDeleteAsync(admin, summary, cancellationToken);

            default:
                return await _laps!.IsManagedAsync(admin.Account, summary.Id, cancellationToken)
                    ? Result(AdminBulkItemState.Change, "Its LAPS password will expire, so Windows sets a new one at its next check.")
                    : Result(AdminBulkItemState.Skip, "LAPS doesn't manage its password (no expiry is set), or you can't read it.", AdminSecretErrorCodes.NotManaged);
        }
    }

    /// <summary>
    /// Checks the object again and applies the action to it, as the admin. Account flags are swapped (the exact value read
    /// removed, the new one added) and read again if someone changed them meanwhile, so another change is never undone.
    /// </summary>
    /// <param name="expected">For <see cref="AdminBulkAction.SetAttribute"/>: the values the preview showed (<see cref="BulkEvaluation.Before"/>).</param>
    public async Task<AdminBulkOutcome> ApplyAsync(AdminSession admin, BulkTarget target, Guid planId, Guid id, string name, string? expected, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        var account = admin.Account.SamAccountName;
        var label = $"{name} ({id:D})";
        try
        {
            for (var attempt = 1; ; attempt++)
            {
                // A destination is read again by objectGUID for each object, so a destination renamed or moved since the
                // preview (or since the last object) is checked and named as it is now.
                if (target.Request.Action == AdminBulkAction.Move)
                {
                    var (container, refused) = await DestinationAsync(admin, target.Request, cancellationToken);
                    if (refused is { } why)
                    {
                        LogSkipped(logger, account, target.Description, label, planId, why.Reason);
                        return new AdminBulkOutcome(id, name, AdminBulkOutcomeState.Skipped, why.Message, why.Code);
                    }

                    target = target with { Container = container };
                }

                var evaluation = await EvaluateAsync(admin, target, id, cancellationToken);
                label = $"{evaluation.Name} ({id:D})";
                if (evaluation.State == AdminBulkItemState.Skip)
                {
                    LogSkipped(logger, account, target.Description, label, planId, evaluation.Detail);
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Skipped, evaluation.Detail, evaluation.Code);
                }

                if (evaluation.State == AdminBulkItemState.NoChange)
                {
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.NoChange, evaluation.Detail);
                }

                // Someone changed the value since the preview: the admin approved replacing what they saw, not this.
                if (target.Request.Action is AdminBulkAction.SetAttribute or AdminBulkAction.AddNote && !string.Equals(evaluation.Before, expected, StringComparison.Ordinal))
                {
                    const string changed = "Its value changed since the preview, so it was left alone. Preview again to change it.";
                    LogSkipped(logger, account, target.Description, label, planId, "the value changed since the preview");
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Skipped, changed, AdminErrorCodes.ChangedMeanwhile);
                }

                // A user added to (or removed from) a group may lose the right to change a password they must change; see MustChangeMembers.
                var watch = target.Request.Action is AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup && evaluation.Kind == AdminObjectKind.User
                    ? await mustChange.WatchAsync(admin.Account, [evaluation.Id], cancellationToken)
                    : null;
                var outcome = await ChangeAsync(admin, target, evaluation, cancellationToken);
                if (outcome == AdminChangeOutcome.Conflict && attempt < Attempts && target.Request.Action is AdminBulkAction.Enable or AdminBulkAction.Disable or AdminBulkAction.SetAttribute or AdminBulkAction.AddNote or AdminBulkAction.ExpireLapsPassword)
                {
                    continue;
                }

                // The removal is strict: a membership SHIP couldn't see that turns out not to be there is no change.
                if (target.Request.Action == AdminBulkAction.RemoveFromGroup && !evaluation.MemberConfirmed &&
                    outcome is AdminChangeOutcome.Conflict or AdminChangeOutcome.ValueRejected)
                {
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.NoChange, "It wasn't a direct member.");
                }

                // Once removed, the check and any putting back finish even if the portal goes away. The strict removal succeeded,
                // so it was a member and this removed it: putting it back adds nothing that wasn't there.
                if (outcome == AdminChangeOutcome.Done && target.Request.Action == AdminBulkAction.RemoveFromGroup &&
                    await consoleAccess.AfterRemovalAsync(admin,
                        () => objects.Directory.ModifyAsync(admin.Account, target.Group!.Id,
                            [new AdminModification("member", [], [Encoding.UTF8.GetBytes(evaluation.Entry!.DistinguishedName)])], permissive: true, CancellationToken.None),
                        CancellationToken.None) is not AdminConsoleAccess.Kept.Yes and var kept)
                {
                    var why = kept == AdminConsoleAccess.Kept.PutBack ? AdminConsoleAccess.PutBackMessage : AdminConsoleAccess.NotPutBackMessage;
                    LogFailed(logger, account, target.Description, label, planId, kept == AdminConsoleAccess.Kept.PutBack
                        ? "it would have removed the admin from the admin group, so it was put back"
                        : "it removed the admin from the admin group and couldn't be put back");
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Failed, why, AdminErrorCodes.SelfAction, PartlyDone: kept != AdminConsoleAccess.Kept.PutBack);
                }

                // Taken out again only when this add made them a member: the preview found them outside the group, or their
                // permissions now certainly deny the change they could make before (a deny SHIP couldn't see before may be old).
                if (outcome == AdminChangeOutcome.Done && watch is not null && target.Request.Action == AdminBulkAction.AddToGroup &&
                    (await watch.StrandedAsync()).Any(item => (item.Denied && item.WasAllowed) || evaluation.MemberConfirmed))
                {
                    var undo = await TakeBackAsync(admin, target.Group!.Id,
                        new AdminModification("member", [Encoding.UTF8.GetBytes(evaluation.Entry!.DistinguishedName)], []), permissive: false);
                    var why = undo == AdminChangeOutcome.Done
                        ? "They must change their password at next sign-in, and in this group might not be allowed to (it's denied to the group, or SHIP couldn't tell), so they couldn't sign in. They were taken out of it again."
                        : "They must change their password at next sign-in, and in this group might not be allowed to (it's denied to the group, or SHIP couldn't tell), so they couldn't sign in. SHIP couldn't take them out of it again; remove them, or clear \"must change password\".";
                    LogFailed(logger, account, target.Description, label, planId, undo == AdminChangeOutcome.Done
                        ? "the user must change their password and might not be allowed to in the group, so they were taken out again"
                        : "the user must change their password and might not be allowed to in the group, and couldn't be taken out again");
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Failed, why, AdminErrorCodes.MustChangeNotPossible, PartlyDone: undo != AdminChangeOutcome.Done);
                }

                // The strict removal succeeded, so this removed them: putting them back adds nothing that wasn't there.
                if (outcome == AdminChangeOutcome.Done && watch is not null && target.Request.Action == AdminBulkAction.RemoveFromGroup &&
                    (await watch.StrandedAsync([evaluation.Id])).Count > 0)
                {
                    var back = await TakeBackAsync(admin, target.Group!.Id,
                        new AdminModification("member", [], [Encoding.UTF8.GetBytes(evaluation.Entry!.DistinguishedName)]), permissive: true);
                    var why = back == AdminChangeOutcome.Done
                        ? "They must change their password at next sign-in, and outside this group might not be allowed to (the group is what allows it, or SHIP couldn't tell), so they couldn't sign in. They were put back in it."
                        : "They must change their password at next sign-in, and outside this group might not be allowed to (the group is what allows it, or SHIP couldn't tell), so they couldn't sign in. SHIP couldn't put them back in it; add them again, or clear \"must change password\".";
                    LogFailed(logger, account, target.Description, label, planId, back == AdminChangeOutcome.Done
                        ? "the user must change their password and might not be allowed to outside the group, so they were put back"
                        : "the user must change their password and might not be allowed to outside the group, and couldn't be put back");
                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Failed, why, AdminErrorCodes.MustChangeNotPossible, PartlyDone: back != AdminChangeOutcome.Done);
                }

                if (outcome == AdminChangeOutcome.Done)
                {
                    LogDone(logger, account, target.Description, label, planId);
                    if (target.Request.Action == AdminBulkAction.Enable && evaluation.Kind == AdminObjectKind.User && evaluation.Entry is { } enabled)
                    {
                        await pendingMark.ClearAsync(
                            admin, evaluation.Id, enabled.DistinguishedName, enabled.Text("sAMAccountName") ?? evaluation.Name, enabled.Text("description"), cancellationToken);
                    }

                    if (target.Request.Action == AdminBulkAction.Unlock && AdminObjectText.SidText(evaluation.Entry?.Bytes("objectSid")) is { } unlocked)
                    {
                        notices.ByAdmin(SecurityEvent.AccountUnlocked, unlocked, evaluation.Entry!.Text("sAMAccountName") ?? evaluation.Name, admin.Account);
                    }

                    return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Done, Done(target.Request.Action));
                }

                var (code, message, reason) = Failure(target.Request.Action, outcome);
                LogFailed(logger, account, target.Description, label, planId, reason);
                return new AdminBulkOutcome(id, evaluation.Name, AdminBulkOutcomeState.Failed, message, code);
            }
        }
#pragma warning disable CA1031 // One object failing (the directory call threw) must not stop the rest; it's reported and logged with the exception.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogError(logger, ex, account, target.Description, label, planId);
            return new AdminBulkOutcome(id, name, AdminBulkOutcomeState.Failed, "The directory couldn't make the change. The broker's event log has the details.", BrokerErrorCodes.BrokerError);
        }
    }

    /// <summary>
    /// Takes a group change back for a user it would have left unable to sign in. The change is already made, so this
    /// finishes even if the portal goes away, and a directory call that throws counts as failed, so the outcome still says
    /// what to do.
    /// </summary>
    private async Task<AdminChangeOutcome> TakeBackAsync(AdminSession admin, Guid group, AdminModification modification, bool permissive)
    {
        try
        {
            return await objects.Directory.ModifyAsync(admin.Account, group, [modification], permissive, CancellationToken.None);
        }
#pragma warning disable CA1031 // The change was made: a take-back that throws is reported as not taken back, not as a generic error.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return AdminChangeOutcome.Failed;
        }
    }
    private Task<AdminChangeOutcome> ChangeAsync(AdminSession admin, BulkTarget target, BulkEvaluation evaluation, CancellationToken cancellationToken)
    {
        var entry = evaluation.Entry;
        switch (target.Request.Action)
        {
            case AdminBulkAction.Enable or AdminBulkAction.Disable:
                var flags = entry!.Number("userAccountControl")!.Value;
                var updated = target.Request.Action == AdminBulkAction.Enable ? flags & ~AccountDisabled : flags | AccountDisabled;
                return objects.Directory.ModifyAsync(admin.Account, evaluation.Id,
                    [new AdminModification("userAccountControl", [Number(flags)], [Number(updated)])], permissive: false, cancellationToken);
            case AdminBulkAction.Unlock:
                return users.UnlockAsync(admin.Account, evaluation.Id, cancellationToken);
            case AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup:
                byte[][] member = [Encoding.UTF8.GetBytes(entry!.DistinguishedName)];
                var add = target.Request.Action == AdminBulkAction.AddToGroup;
                // Removing is strict, so a member removed meanwhile is reported rather than put back later as if this removed it.
                return objects.Directory.ModifyAsync(admin.Account, target.Group!.Id,
                    [new AdminModification("member", add ? [] : member, add ? member : [])], permissive: add, cancellationToken);
            case AdminBulkAction.Move:
                return moves.MoveAsync(admin, evaluation.Moved!, target.Container!, cancellationToken);
            case AdminBulkAction.SetAttribute or AdminBulkAction.AddNote:
                return objects.Directory.ModifyAsync(admin.Account, evaluation.Id, evaluation.Edit!.Modifications, permissive: false, cancellationToken);
            case AdminBulkAction.Delete:
                // Never a tree delete: an object that holds anything was skipped, and Active Directory refuses a plain delete of one that does now.
                return lifecycle.Directory.DeleteAsync(admin.Account, evaluation.Id, subtree: false, cancellationToken);
            default:
                return _laps!.ExpireAsync(admin.Account, evaluation.Id, cancellationToken);
        }
    }

    private async Task<(BulkTarget? Target, (string Code, string Message, string Reason)? Refusal)> PrepareGroupAsync(
        AdminSession admin, BulkRequest request, CancellationToken cancellationToken)
    {
        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(request.Group!.Value), cancellationToken) is not { } group)
        {
            return (null, (AdminErrorCodes.NotFound, "That group doesn't exist anymore, or you can't see it.", "the group doesn't exist or isn't visible to the admin"));
        }

        var label = group.Label;
        if (group.Details.Summary.Kind != AdminObjectKind.Group)
        {
            return (null, (AdminErrorCodes.WrongKind, $"{group.Details.Summary.Name} isn't a group.", $"{label} isn't a group"));
        }

        if (group.Details.IsCritical)
        {
            return (null, (AdminErrorCodes.ProtectedAccount, "SHIP never changes this group. It's critical to the domain.", $"{label} is a critical object"));
        }

        if (group.Details.Summary.IsProtected && !gate.Policy.AllowProtectedAccounts)
        {
            return (null, (AdminErrorCodes.ProtectedAccount, "Changes to protected groups (such as Domain Admins) are turned off on this broker.",
                $"{label} is protected (adminCount=1) and the policy doesn't allow it"));
        }

        var rights = await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(group.Id), ["objectGUID", "allowedAttributesEffective"], AdminObjects.MaxValues, cancellationToken);
        if (rights is null || !rights.Texts("allowedAttributesEffective").Contains("member", StringComparer.OrdinalIgnoreCase))
        {
            return (null, (AdminErrorCodes.AccessDenied, "Active Directory doesn't let you change this group's members.", $"the admin can't write member on {label}"));
        }

        var verb = request.Action == AdminBulkAction.AddToGroup ? "Add to" : "Remove from";
        // For the readers group, only what's in the app accounts OU may join; "" (no OU found) lets nothing in.
        var appOu = appAccounts.IsReadersGroup(group.Id) ? await appAccounts.OuDnAsync(cancellationToken) ?? string.Empty : null;
        return (new BulkTarget(request, $"{verb} {group.Details.Summary.Name}", Group: group, AppOuDn: appOu), null);
    }

    private async Task<(BulkTarget? Target, (string Code, string Message, string Reason)? Refusal)> PrepareMoveAsync(
        AdminSession admin, BulkRequest request, CancellationToken cancellationToken)
    {
        // Read first, so a Copy, rename, move and delete section that can't be used refuses bulk moves as it refuses Move.
        _ = moves.MaxObjects;
        var (container, refused) = await DestinationAsync(admin, request, cancellationToken);
        return container is null ? (null, refused) : (new BulkTarget(request, $"Move to {Path(container.Details.Summary)}", Container: container), null);
    }

    private async Task<(AdminObjectState? Container, (string Code, string Message, string Reason)? Refusal)> DestinationAsync(
        AdminSession admin, BulkRequest request, CancellationToken cancellationToken)
    {
        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(request.Container!.Value), cancellationToken) is not { } container)
        {
            return (null, (AdminErrorCodes.NotFound, "That OU or container doesn't exist anymore, or you can't see it.", "the destination doesn't exist or isn't visible to the admin"));
        }

        if (await moves.DestinationProblemAsync(admin, container, cancellationToken) is { } problem)
        {
            return (null, (AdminErrorCodes.WrongKind, problem, $"{container.Label} isn't a place objects can be moved to"));
        }

        return (container, null);
    }

    /// <summary>
    /// A move checked the way Move checks it. The admin's own account, or an OU it's in, is left for Move on its page, which
    /// asks the admin to confirm first.
    /// </summary>
    private async Task<BulkEvaluation> EvaluateMoveAsync(AdminSession admin, AdminObjectState destination, AdminObjectSummary summary, CancellationToken cancellationToken)
    {
        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(summary.Id), cancellationToken) is not { } state)
        {
            return Missing(summary.Id);
        }

        BulkEvaluation Result(AdminBulkItemState itemState, string detail, string? code = null) =>
            new(summary.Id, summary.Name, summary.Kind, summary.Location, itemState, detail, code, state.Entry, Moved: state);

        var inside = await moves.InsideAsync(admin, state, cancellationToken);
        if (AdminMoves.IsOrHoldsAdmin(state, admin) || inside.HoldsAdmin)
        {
            return Result(AdminBulkItemState.Skip, "This is your own account, or holds it. Move it on its page, where SHIP asks you to confirm first.", AdminErrorCodes.SelfAction);
        }

        var (skip, alreadyThere) = await moves.CheckAsync(admin, state, inside, destination, cancellationToken);
        return skip is { } refused ? Result(AdminBulkItemState.Skip, refused.Message, refused.Code)
            : alreadyThere ? Result(AdminBulkItemState.NoChange, "It's already there.")
            : Result(AdminBulkItemState.Change, $"Will move from {summary.Location} to {Path(destination.Details.Summary)}.");
    }

    /// <summary>
    /// Deleting in bulk follows Delete (<see cref="AdminLifecyclePolicy.AllowDelete"/>), and only while the AD Recycle Bin is
    /// on, so every object deleted can be restored with its attributes and groups.
    /// </summary>
    private async Task<(BulkTarget? Target, (string Code, string Message, string Reason)? Refusal)> PrepareDeleteAsync(
        AdminSession admin, BulkRequest request, CancellationToken cancellationToken)
    {
        if (!lifecycle.Policy.AllowDelete)
        {
            return (null, (AdminLifecycleErrorCodes.DeleteDisabled, "Deleting objects is turned off in the broker policy.", "deleting is turned off"));
        }

        bool? recycleBin;
        try
        {
            recycleBin = await lifecycle.Directory.IsRecycleBinEnabledAsync(admin.Account, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            recycleBin = null;
        }

        return recycleBin == true
            ? (new BulkTarget(request, "Delete"), null)
            : (null, (AdminQueryErrorCodes.ActionUnavailable,
                "Deleting many objects at once needs the AD Recycle Bin on, so each one can be restored. Delete them one at a time from their pages instead.",
                recycleBin is null ? "whether the AD Recycle Bin is on couldn't be read" : "the AD Recycle Bin is off"));
    }

    /// <summary>
    /// A delete checked the way Delete checks it (<see cref="AdminDeletions"/>): never the admin's own account, critical or
    /// protected-from-deletion objects, and in bulk never one that holds anything (BitLocker keys, devices), which Delete on
    /// its page shows first.
    /// </summary>
    private async Task<BulkEvaluation> EvaluateDeleteAsync(AdminSession admin, AdminObjectSummary summary, CancellationToken cancellationToken)
    {
        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(summary.Id), cancellationToken) is not { } state)
        {
            return Missing(summary.Id);
        }

        BulkEvaluation Result(AdminBulkItemState itemState, string detail, string? code = null) =>
            new(summary.Id, summary.Name, summary.Kind, summary.Location, itemState, detail, code, state.Entry);

        var plan = await deletions.PlanAsync(admin, state, lifecycle.Policy, cancellationToken);
        if (plan.Blocker is { } blocked)
        {
            return Result(AdminBulkItemState.Skip, blocked.Message, blocked.Code);
        }

        if (plan.InsideCount > 0 || plan.Preview.ChildCount is > 0)
        {
            return Result(AdminBulkItemState.Skip, "It holds other objects (such as BitLocker keys or devices). Delete it on its page, which shows what goes with it.",
                AdminLifecycleErrorCodes.NotEmpty);
        }

        return plan.Preview.RecycleBinEnabled == true
            ? Result(AdminBulkItemState.Change, "Will be deleted. The AD Recycle Bin can restore it.")
            : Result(AdminBulkItemState.Skip, "SHIP couldn't confirm the AD Recycle Bin is on, so it won't delete it here.", AdminQueryErrorCodes.ActionUnavailable);
    }
    private (BulkTarget? Target, (string Code, string Message, string Reason)? Refusal) PrepareAttribute(BulkRequest request, QueriesPolicy policy)
    {
        var note = request.Action == AdminBulkAction.AddNote;
        var wanted = note ? NoteAttribute : request.Attribute;
        var attribute = policy.BulkAttributeNames.FirstOrDefault(name => string.Equals(name, wanted, StringComparison.OrdinalIgnoreCase));
        if (attribute is null || !QueriesPolicy.MayBulkSet(attribute))
        {
            return (null, (AdminErrorCodes.NotEditable, note
                ? "Adding a note needs bulk actions to be allowed to set description (Settings, Queries and bulk actions)."
                : "Bulk actions can't set that attribute. An admin can allow it in Settings.", $"{wanted} isn't in Queries:BulkAttributes"));
        }

        if (objects.Rules.NeverRead.Contains(attribute) || gate.Policy.ReadOnly.Contains(attribute))
        {
            return (null, (AdminErrorCodes.NotEditable, $"{attribute} is hidden or read-only in the broker policy.", $"{attribute} is hidden or read-only in the Admin policy"));
        }

        if (!gate.Policy.AllowAttributeEditing)
        {
            return (null, (AdminErrorCodes.EditingDisabled, "Editing attributes is turned off in the broker policy.", "attribute editing is turned off"));
        }

        if (note)
        {
            // Described without the note's text, since the bulk audit events log this; the per-object preview shows the text.
            return (new BulkTarget(request, "Add a note to the description", Attribute: attribute), null);
        }

        var verb = string.IsNullOrEmpty(request.Value) ? "Clear" : "Set";
        return (new BulkTarget(request, $"{verb} {attribute}", Attribute: attribute), null);
    }

    private async Task<BulkEvaluation> EvaluateAttributeAsync(AdminSession admin, BulkTarget target, Guid id, CancellationToken cancellationToken)
    {
        if (await sheets.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is not { } sheet)
        {
            return Missing(id);
        }

        var summary = sheet.Summary;
        if (Shared(AdminBulkAction.SetAttribute, summary, sheet.IsCritical) is { } refused)
        {
            return refused;
        }

        var sid = AdminObjectText.SidText(sheet.Head.Bytes("objectSid"));
        return Guard(admin, await AsksAlwaysAsync(admin, target, summary, sid, cancellationToken), await EvaluateSheetAsync(admin, target, sheet, cancellationToken));
    }

    private async Task<BulkEvaluation> EvaluateSheetAsync(AdminSession admin, BulkTarget target, AdminSheetSource sheet, CancellationToken cancellationToken)
    {
        var summary = sheet.Summary;
        var attribute = target.Attribute!;
        var note = target.Request.Action == AdminBulkAction.AddNote;
        var current = sheet.Values.Texts(attribute);
        BulkEvaluation Result(AdminBulkItemState state, string detail, string? code = null, AdminEditPlan? edit = null) =>
            new(summary.Id, summary.Name, summary.Kind, summary.Location, state, detail, code, sheet.Head, edit, Before: string.Join('\u0001', current));

        // Replacing every value of one with several (or more than SHIP read) would drop values the preview never showed.
        if (current.Count > 1 || sheet.Values.IsTruncated(attribute))
        {
            return Result(AdminBulkItemState.Skip, $"{attribute} has more than one value here, so a bulk action doesn't replace them. Change it on its page.", AdminErrorCodes.NotEditable);
        }

        var value = note ? Noted(current, target.Request.Value!) : target.Request.Value ?? string.Empty;
        if (note && current is [var described] && described.Contains(target.Request.Value!, StringComparison.Ordinal))
        {
            return Result(AdminBulkItemState.NoChange, "Its description already has this note.");
        }

        if (note && value.Length > AdminBulkPreviewRequest.MaxValueLength)
        {
            return Result(AdminBulkItemState.Skip, "Its description would be too long with the note. Shorten it on its page first.", AdminErrorCodes.ValueRejected);
        }

        if (value.Length == 0 ? current.Count == 0 : current is [var only] && string.Equals(only, value, StringComparison.Ordinal))
        {
            return Result(AdminBulkItemState.NoChange, value.Length == 0 ? "It has no value already." : "It already has that value.");
        }

        var plan = await sheets.PlanAsync(sheet, [new AdminAttributeEdit(attribute, current, value.Length == 0 ? [] : [value])], _ => Task.FromResult<string?>(null));
        if (plan.Refusal is { } refusal)
        {
            return Result(AdminBulkItemState.Skip, refusal.Message, refusal.Code);
        }

        if (summary.Kind == AdminObjectKind.Group && attribute.Equals("groupType", StringComparison.OrdinalIgnoreCase) &&
            await consoleAccess.MayRunThroughAsync(admin, AdminObjectText.SidText(sheet.Head.Bytes("objectSid")), cancellationToken))
        {
            return Result(AdminBulkItemState.Skip, AdminConsoleAccess.GroupTypeMessage, AdminErrorCodes.SelfAction);
        }

        var detail = note ? $"The note will be added to its description: \"{Short(value)}\"." : (current.Count, value.Length) switch
        {
            (0, _) => $"{attribute} will be set to \"{Short(value)}\".",
            (_, 0) => $"{attribute} \"{Short(current[0])}\" will be cleared.",
            _ => $"{attribute} \"{Short(current[0])}\" will become \"{Short(value)}\".",
        };
        return Result(AdminBulkItemState.Change, detail, edit: plan);
    }

    private BulkEvaluation Membership(
        BulkTarget target, AdminObjectSummary summary, AdminEntry entry, string? sid, bool self,
        Func<AdminBulkItemState, string, string?, BulkEvaluation> result)
    {
        var group = target.Group!;
        var add = target.Request.Action == AdminBulkAction.AddToGroup;
        if (summary.Id == group.Id)
        {
            return result(AdminBulkItemState.Skip, "A group can't be a member of itself.", BrokerErrorCodes.InvalidRequest);
        }

        if (!add && self && IsAdminGroup(group))
        {
            return result(AdminBulkItemState.Skip, "You can't remove yourself from the group that runs the directory admin console.", AdminErrorCodes.SelfAction);
        }

        if (add && target.AppOuDn is { } appOu)
        {
            if (self)
            {
                return result(AdminBulkItemState.Skip, AppAccounts.SelfJoinMessage, AdminErrorCodes.SelfAction);
            }

            if (appOu.Length == 0 || !AdminLifecycleText.IsAtOrUnder(entry.DistinguishedName, appOu))
            {
                return result(AdminBulkItemState.Skip, AppAccounts.OutsideJoinMessage, AdminErrorCodes.WrongKind);
            }
        }

        // Windows doesn't list the primary group in member or memberOf.
        if (IsPrimaryGroup(group, sid, entry.Number("primaryGroupID")))
        {
            return add
                ? result(AdminBulkItemState.NoChange, "It's already in this group, as its primary group.", null)
                : result(AdminBulkItemState.Skip, "This is its primary group, which can't be removed here. Change its primary group first.", AdminErrorCodes.ValueRejected);
        }

        // When the policy hides memberOf, membership can't be told; the change itself ignores members already there or gone.
        if (objects.Rules.NeverRead.Contains("memberOf"))
        {
            return result(AdminBulkItemState.Change, add ? $"Will be added to {group.Details.Summary.Name}, unless it's already a member." : $"Will be removed from {group.Details.Summary.Name}, if it's a direct member.", null);
        }

        var isMember = entry.Texts("memberOf").Select(AdminObjectText.ParseLink)
            .Any(link => link.Id == group.Id || string.Equals(link.DistinguishedName, group.Entry.DistinguishedName, StringComparison.OrdinalIgnoreCase));

        // In more groups than SHIP reads: not finding this one doesn't mean it isn't a member, so it's left to the change,
        // which ignores members already there or gone.
        if (!isMember && entry.IsTruncated("memberOf"))
        {
            return result(AdminBulkItemState.Change, add
                ? $"Will be added to {group.Details.Summary.Name}, unless it's already a member (it's in more groups than SHIP reads)."
                : $"Will be removed from {group.Details.Summary.Name}, if it's a direct member (it's in more groups than SHIP reads).", null);
        }

        // No groups at all may also be groups the admin isn't allowed to read, so that confirms nothing either.
        if (!isMember && entry.Raw("memberOf").Count == 0)
        {
            return result(AdminBulkItemState.Change, add ? $"Will be added to {group.Details.Summary.Name}, unless it's already a member." : $"Will be removed from {group.Details.Summary.Name}, if it's a direct member.", null);
        }

        return (add, isMember) switch
        {
            (true, true) => result(AdminBulkItemState.NoChange, "It's already a member.", null),
            (false, false) => result(AdminBulkItemState.NoChange, "It isn't a direct member.", null),
            (true, false) => result(AdminBulkItemState.Change, $"Will be added to {group.Details.Summary.Name}.", null) with { MemberConfirmed = true },
            _ => result(AdminBulkItemState.Change, $"Will be removed from {group.Details.Summary.Name}.", null) with { MemberConfirmed = true },
        };
    }

    /// <summary>The rules every action shares: the kind of object it applies to, critical objects and protected accounts.</summary>
    private BulkEvaluation? Shared(AdminBulkAction action, AdminObjectSummary summary, bool critical)
    {
        BulkEvaluation Skip(string detail, string code) => new(summary.Id, summary.Name, summary.Kind, summary.Location, AdminBulkItemState.Skip, detail, code);
        if (!AppliesTo(action, summary.Kind))
        {
            return Skip($"This action doesn't apply to {AdminObjectNoun(summary.Kind)}.", AdminErrorCodes.WrongKind);
        }

        if (critical)
        {
            return Skip("SHIP never changes this object. It's critical to the domain.", AdminErrorCodes.ProtectedAccount);
        }

        return summary.IsProtected && !gate.Policy.AllowProtectedAccounts
            ? Skip("It's protected (adminCount=1), and changes to protected accounts are turned off on this broker.", AdminErrorCodes.ProtectedAccount)
            : null;
    }

    private static bool AppliesTo(AdminBulkAction action, AdminObjectKind kind) => action switch
    {
        AdminBulkAction.Enable or AdminBulkAction.Disable => kind is AdminObjectKind.User or AdminObjectKind.Computer,
        AdminBulkAction.Unlock => kind == AdminObjectKind.User,
        AdminBulkAction.Delete => kind is AdminObjectKind.User or AdminObjectKind.Computer,
        AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup => AdminObjectText.IsPrincipal(kind),
        AdminBulkAction.Move => AdminObjectText.IsPrincipal(kind),
        AdminBulkAction.SetAttribute or AdminBulkAction.AddNote => kind is AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Computer or AdminObjectKind.Contact,
        _ => kind == AdminObjectKind.Computer,
    };

    private static string AdminObjectNoun(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => "users",
        AdminObjectKind.Group => "groups",
        AdminObjectKind.Computer => "computers",
        AdminObjectKind.Contact => "contacts",
        AdminObjectKind.ServiceAccount => "service accounts",
        AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container or AdminObjectKind.Domain => "OUs and containers",
        _ => "this kind of object",
    };

    private bool IsAdminGroup(AdminObjectState group) => gate.Policy.IsAdminGroup(group.Details.Summary.SamAccountName, group.Entry.DistinguishedName);

    private static bool IsPrimaryGroup(AdminObjectState group, string? memberSid, long? primaryGroupId) =>
        group.Details.Sid is { } groupSid && memberSid is not null && primaryGroupId is { } rid &&
        groupSid.LastIndexOf('-') is var dash and > 0 && memberSid.LastIndexOf('-') is var memberDash and > 0 &&
        string.Equals(groupSid[..dash], memberSid[..memberDash], StringComparison.OrdinalIgnoreCase) &&
        string.Equals(groupSid[(dash + 1)..], rid.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);

    private static BulkEvaluation Missing(Guid id) =>
        new(id, id.ToString("D"), AdminObjectKind.Other, string.Empty, AdminBulkItemState.Skip, "It doesn't exist anymore, or you can't see it.", AdminErrorCodes.NotFound);

    private static string Path(AdminObjectSummary container) => $"{container.Location}/{container.Name}";

    /// <summary>The description with the note added at the end, after a space.</summary>
    private static string Noted(IReadOnlyList<string> current, string note) =>
        current is [var only] && only.Trim().Length > 0 ? $"{only.TrimEnd()} {note}" : note;

    private static string Short(string value) => value.Length <= ShownValueLength ? value : value[..ShownValueLength] + "…";

    private static byte[] Number(long value) => Encoding.UTF8.GetBytes(value.ToString(CultureInfo.InvariantCulture));

    private static string Done(AdminBulkAction action) => action switch
    {
        AdminBulkAction.Enable => "Enabled.",
        AdminBulkAction.Disable => "Disabled.",
        AdminBulkAction.Unlock => "Unlocked.",
        AdminBulkAction.AddToGroup => "Added.",
        AdminBulkAction.RemoveFromGroup => "Removed.",
        AdminBulkAction.Move => "Moved.",
        AdminBulkAction.SetAttribute => "Changed.",
        AdminBulkAction.AddNote => "Note added.",
        AdminBulkAction.Delete => "Deleted. The AD Recycle Bin can restore it.",
        _ => "Its LAPS password expired.",
    };

    private static (string Code, string Message, string Reason) Failure(AdminBulkAction action, AdminChangeOutcome outcome) => outcome switch
    {
        AdminChangeOutcome.NotFound => (AdminErrorCodes.NotFound, "It doesn't exist anymore, or you can't see it.", "the object disappeared"),
        AdminChangeOutcome.AccessDenied => (AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to do that.", "Active Directory denied access"),
        AdminChangeOutcome.NameTaken when action == AdminBulkAction.Move =>
            (AdminLifecycleErrorCodes.NameTaken, "Something with the same name is already there.", "an object with the same name is already in the destination"),
        AdminChangeOutcome.Conflict => (AdminErrorCodes.ChangedMeanwhile, "It kept changing while SHIP was changing it. Preview again.", "the object changed meanwhile"),
        AdminChangeOutcome.ValueRejected => (AdminErrorCodes.ValueRejected, "Active Directory refused the change.", "Active Directory refused the change"),
        _ => (BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error"),
    };

    [LoggerMessage(EventId = 7361, Level = LogLevel.Information, Message = "Admin {Admin}: bulk action \"{Action}\" on {Target} succeeded (plan {Plan}).")]
    private static partial void LogDone(ILogger logger, string admin, string action, string target, Guid plan);

    [LoggerMessage(EventId = 7362, Level = LogLevel.Warning, Message = "Admin {Admin}: bulk action \"{Action}\" on {Target} skipped (plan {Plan}): {Reason}")]
    private static partial void LogSkipped(ILogger logger, string admin, string action, string target, Guid plan, string reason);

    [LoggerMessage(EventId = 7363, Level = LogLevel.Warning, Message = "Admin {Admin}: bulk action \"{Action}\" on {Target} failed (plan {Plan}): {Reason}.")]
    private static partial void LogFailed(ILogger logger, string admin, string action, string target, Guid plan, string reason);

    [LoggerMessage(EventId = 7366, Level = LogLevel.Error, Message = "Admin {Admin}: bulk action \"{Action}\" on {Target} failed with an error (plan {Plan}).")]
    private static partial void LogError(ILogger logger, Exception exception, string admin, string action, string target, Guid plan);
}
