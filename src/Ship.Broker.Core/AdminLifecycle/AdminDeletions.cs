using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// What deleting an object would lose, and whether SHIP would do it: never critical objects, the admin's own account (or an
/// OU it's in) or the admin group; objects protected from accidental deletion only once that's cleared. An object with
/// others inside (an OU, or a computer with BitLocker keys) is deleted with them only when nothing inside is critical,
/// protected from deletion or hidden from the admin, there are no more than <see cref="AdminLifecyclePolicy.MaxSubtreeDelete"/>,
/// and, for OUs and containers, <see cref="AdminLifecyclePolicy.AllowSubtreeDelete"/> is on. What's inside is read as the
/// broker, since Active Directory's tree delete removes it all whatever the admin can see.
/// </summary>
public sealed class AdminDeletions(AdminLifecycleActions actions, AdminGroupRoutes routes)
{
    /// <summary>The preview, and the refusal when SHIP won't delete it (as it is now).</summary>
    public sealed record Plan(AdminDeletePreview Preview, (string Code, string Message, string Reason)? Blocker)
    {
        /// <summary>What was inside when the plan was made (objectGUIDs), so the delete can check it's still exactly that.</summary>
        public IReadOnlySet<Guid> Inside { get; init; } = new HashSet<Guid>();

        /// <summary>How many objects were inside, those without an objectGUID included.</summary>
        public int InsideCount { get; init; }
    }

    public async Task<Plan> PlanAsync(AdminSession admin, AdminObjectState state, AdminLifecyclePolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(policy);
        var summary = state.Details.Summary;
        var dn = state.Entry.DistinguishedName;
        var protectedFromDeletion = await actions.Objects.Directory.IsProtectedFromDeletionAsync(admin.Account, state.Id, cancellationToken);
        var recycleBin = await actions.Directory.IsRecycleBinEnabledAsync(admin.Account, cancellationToken);
        var inside = await actions.InsideAsync(admin, state, AdminLifecycleActions.EverythingInside, policy.MaxSubtreeDelete, cancellationToken);
        var hidden = 0;
        if (inside.Any)
        {
            // What the admin can see inside, as the admin. Objects only the broker sees aren't deleted unseen.
            var search = new AdminEntrySearch(state.Id, true, AdminObjectFilter.Any, string.Empty, false, true, null, AdminLifecycleActions.EverythingInside,
                ["objectGUID"], policy.MaxSubtreeDelete + 1);
            var visible = (await actions.Objects.Directory.SearchAsync(admin.Account, search, cancellationToken)).Entries
                .Select(AdminObjects.Id).OfType<Guid>().ToHashSet();
            hidden = inside.Ids.Count(id => !visible.Contains(id)) + (inside.Count - inside.Ids.Count);
        }

        // A group (or an OU or container, with the groups in it) may be one the admin is in the admin group through. What
        // goes is named by objectGUID (the target and everything read inside it), as the delete itself names it, so a move
        // meanwhile can't make a deleted group look like one that stays; anything inside that couldn't be listed is unknown.
        var kind = summary.Kind;
        var routeAtRisk = false;
        if (kind == AdminObjectKind.Group || AdminObjectText.IsContainer(kind))
        {
            routeAtRisk = inside.Truncated || inside.Ids.Count != inside.Count ||
                          await routes.KeepsAdminAsync(admin, [], new HashSet<Guid>(inside.Ids) { state.Id }, cancellationToken) != true;
        }

        var blockers = await BlockersAsync(admin, state, policy, protectedFromDeletion, inside, hidden, cancellationToken);
        if (await InOwnGroupAsync(admin, state, inside, cancellationToken) is { } own)
        {
            // Ahead of the protection and what's-inside reasons: clearing those wouldn't help.
            blockers.Insert(blockers.FindIndex(item => item.Code is AdminLifecycleErrorCodes.ProtectedFromDeletion or AdminLifecycleErrorCodes.NotEmpty
                or AdminLifecycleErrorCodes.TooMany or AdminErrorCodes.AccessDenied or AdminErrorCodes.ProtectedAccount) is var at and >= 0 ? at : blockers.Count, own);
        }
        else if (routeAtRisk)
        {
            // After the other reasons: a route SHIP can't check (too much inside to read) follows from them.
            blockers.Add((AdminErrorCodes.SelfAction,
                "Deleting it could take you out of the group that runs the directory admin console, through the groups you're in it by (or SHIP can't tell that it wouldn't). Ask another admin.",
                "deleting it could take the admin out of the admin group, or that couldn't be told"));
        }

        (string Code, string Message, string Reason)? blocker = blockers.Count > 0 ? blockers[0] : null;
        var preview = new AdminDeletePreview(
            summary,
            AdminObjectText.ParseLink(dn).Name,
            protectedFromDeletion,
            state.Details.MemberOf.Count,
            state.Details.Group?.MemberCount,
            AdminObjectText.IsContainer(summary.Kind) || inside.Any ? inside.Count - hidden : null,
            inside.Truncated,
            inside.ProtectedFromDeletion,
            recycleBin,
            summary.IsProtected || inside.Any || inside.ProtectedAccounts > 0 ||
                await actions.Gate.StaleForAdminAccountAsync(admin, summary.Kind, state.Details.Sid, cancellationToken),
            blocker?.Message,
            policy.AllowSubtreeDelete || (inside.Any && !AdminObjectText.IsContainer(summary.Kind)),
            [.. blockers.Select(item => item.Message)],
            blockers is [var only] && only == OwnProtection,
            state.Details.MemberOfTruncated || actions.Objects.Rules.NeverRead.Contains("memberOf"),
            state.Details.Group is { } group && (group.MemberCountTruncated || actions.Objects.Rules.NeverRead.Contains("member")));
        return new Plan(preview, blocker) { Inside = inside.Ids, InsideCount = inside.Count };
    }

    /// <summary>
    /// Every reason SHIP won't delete it, most fundamental first (the first is the refusal the delete gives). All of them, so
    /// the dialog never offers to clear protection from accidental deletion while something else would still stop it.
    /// </summary>
    private async Task<List<(string Code, string Message, string Reason)>> BlockersAsync(
        AdminSession admin, AdminObjectState state, AdminLifecyclePolicy policy, bool? protectedFromDeletion, AdminLifecycleActions.Inside inside, int hidden, CancellationToken cancellationToken)
    {
        var dn = state.Entry.DistinguishedName;
        var kind = state.Details.Summary.Kind;
        var blockers = new List<(string Code, string Message, string Reason)>();
        if (!policy.AllowDelete)
        {
            blockers.Add((AdminLifecycleErrorCodes.DeleteDisabled, "Deleting objects is turned off in the broker policy.", "deleting is turned off"));
        }

        if (await actions.RuleAsync(admin, state, needsRecentSignIn: false, cancellationToken) is { Code: not AdminErrorCodes.ReauthenticationRequired } refused)
        {
            blockers.Add(refused);
        }

        if (!AdminLifecycleText.IsLifecycleKind(kind) || AdminLifecycleText.IsInSystemArea(dn))
        {
            blockers.Add((AdminErrorCodes.WrongKind, "SHIP doesn't delete this kind of object.", "not something SHIP deletes"));
        }

        if (AdminSelfChanges.IsSelf(admin, state.Details.Summary.Kind, state.Id, state.Details.Sid) ||
            AdminLifecycleText.IsAtOrUnder(admin.Account.DistinguishedName, dn) || inside.HoldsAdmin)
        {
            blockers.Add((AdminErrorCodes.SelfAction, "You can't delete your own account here, or an OU it's in.", "the admin's own account"));
        }

        if (actions.IsAdminGroup(kind, state.Details.Summary.SamAccountName, dn) || inside.HoldsAdminGroup)
        {
            blockers.Add((AdminErrorCodes.SelfAction, "The group that runs the directory admin console is " + (inside.HoldsAdminGroup ? "inside it" : "this one") + ", so SHIP doesn't delete it.",
                "the admin group"));
        }

        if (protectedFromDeletion == true)
        {
            blockers.Add(OwnProtection);
        }
        else if (protectedFromDeletion is null)
        {
            // Fail closed: protection SHIP can't read may be there.
            blockers.Add((AdminLifecycleErrorCodes.ProtectedFromDeletion,
                "SHIP couldn't read whether it's protected from accidental deletion (you may not be allowed to read its permissions), so it won't delete it.",
                "protection from accidental deletion can't be read"));
        }

        if (!inside.Any)
        {
            return blockers;
        }

        // OUs and containers need the policy's say-so; a user or computer with objects of its own (devices, BitLocker keys)
        // goes with them, as in ADUC, after the same checks and the confirmed count.
        if (AdminObjectText.IsContainer(kind) && !policy.AllowSubtreeDelete)
        {
            blockers.Add((AdminLifecycleErrorCodes.NotEmpty, "It isn't empty. Move or delete what's inside first.", "not empty, and the policy doesn't allow deleting what's inside"));
            return blockers;
        }

        if (inside.Truncated)
        {
            blockers.Add((AdminLifecycleErrorCodes.TooMany,
                $"There are more than {policy.MaxSubtreeDelete} objects inside, more than SHIP deletes in one go. Empty it in smaller steps first.",
                $"more than MaxSubtreeDelete ({policy.MaxSubtreeDelete}) objects inside"));
        }

        if (hidden > 0)
        {
            blockers.Add((AdminErrorCodes.AccessDenied, "Some objects inside it are hidden from you, so SHIP won't delete them unseen. Ask an admin who can see everything inside.",
                $"{hidden} objects inside aren't visible to the admin"));
        }

        if (inside.Critical > 0)
        {
            blockers.Add((AdminErrorCodes.ProtectedAccount, "Something inside is critical to the domain (such as a domain controller), so SHIP won't delete it.", "critical objects inside"));
        }

        if (inside.ProtectedAccounts > 0 && !actions.Gate.Policy.AllowProtectedAccounts)
        {
            blockers.Add((AdminErrorCodes.ProtectedAccount, "Protected accounts or groups (such as Domain Admins members) are inside, and changes to them are turned off on this broker.",
                "protected accounts inside and the policy doesn't allow changing them"));
        }

        if (inside.ProtectedFromDeletion > 0)
        {
            blockers.Add((AdminLifecycleErrorCodes.ProtectedFromDeletion,
                $"{inside.ProtectedFromDeletion} object{(inside.ProtectedFromDeletion == 1 ? " inside is" : "s inside are")} protected from accidental deletion. Clear that on each first, or move them out.",
                "objects inside are protected from accidental deletion"));
        }

        return blockers;
    }

    /// <summary>
    /// Why not, when the object is (or holds) a group the admin is in, directly or through other groups: deleting it could
    /// take away their own access to the console (their membership of the admin group may run through it), and unlike a
    /// member removal it can't simply be put back. The admin's groups are read once, by SID as the DC computes them, and
    /// compared with the groups' SIDs (stable across renames); a group whose SID can't be read, or groups that can't be
    /// read for the admin, count as theirs.
    /// </summary>
    private async Task<(string Code, string Message, string Reason)?> InOwnGroupAsync(
        AdminSession admin, AdminObjectState state, AdminLifecycleActions.Inside inside, CancellationToken cancellationToken)
    {
        var self = state.Details.Summary.Kind == AdminObjectKind.Group;
        if (!self && inside.Groups.Count == 0)
        {
            return null;
        }

        IReadOnlySet<string>? mine;
        try
        {
            mine = await actions.Directory.GroupSidsAsync(admin.Account, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            mine = null;
        }

        if (mine is null)
        {
            return (AdminErrorCodes.SelfAction,
                "SHIP couldn't read which groups you're in, so it won't delete " + (self ? "a group" : "an OU holding groups") +
                " that your access to the console might depend on. Try again, or ask another admin.", "the admin's groups can't be read");
        }

        bool Mine(string? sid) => sid is null || mine.Contains(sid);
        if (self && Mine(state.Details.Sid))
        {
            return Refusal("You're a member of this group", "a group the admin is in");
        }

        return inside.Groups.Any(Mine) ? Refusal("You're a member of a group inside it", "holds a group the admin is in") : null;

        static (string, string, string) Refusal(string start, string reason) => (AdminErrorCodes.SelfAction,
            start + " (perhaps through another group), so SHIP doesn't delete it: that could take away your own access to the console. Ask another admin.", reason);
    }

    private static readonly (string Code, string Message, string Reason) OwnProtection = (AdminLifecycleErrorCodes.ProtectedFromDeletion,
        "It's protected from accidental deletion. Clear that first if it really should go.", "protected from accidental deletion");
}
