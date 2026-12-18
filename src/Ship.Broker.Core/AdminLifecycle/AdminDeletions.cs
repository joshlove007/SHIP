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
public sealed class AdminDeletions(AdminLifecycleActions actions)
{
    /// <summary>The preview, and the refusal when SHIP won't delete it (as it is now).</summary>
    public sealed record Plan(AdminDeletePreview Preview, (string Code, string Message, string Reason)? Blocker);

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

        var blocker = Blocker(admin, state, policy, protectedFromDeletion, inside, hidden);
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
            summary.IsProtected || inside.Any || inside.ProtectedAccounts > 0,
            blocker?.Message,
            policy.AllowSubtreeDelete || (inside.Any && !AdminObjectText.IsContainer(summary.Kind)));
        return new Plan(preview, blocker);
    }

    private (string Code, string Message, string Reason)? Blocker(
        AdminSession admin, AdminObjectState state, AdminLifecyclePolicy policy, bool? protectedFromDeletion, AdminLifecycleActions.Inside inside, int hidden)
    {
        var dn = state.Entry.DistinguishedName;
        var kind = state.Details.Summary.Kind;
        if (!policy.AllowDelete)
        {
            return (AdminLifecycleErrorCodes.DeleteDisabled, "Deleting objects is turned off in the broker policy.", "deleting is turned off");
        }

        if (actions.Rule(admin, state, needsRecentSignIn: false) is { Code: not AdminErrorCodes.ReauthenticationRequired } refused)
        {
            return refused;
        }

        if (!AdminLifecycleText.IsLifecycleKind(kind) || AdminLifecycleText.IsInSystemArea(dn))
        {
            return (AdminErrorCodes.WrongKind, "SHIP doesn't delete this kind of object.", "not something SHIP deletes");
        }

        if (string.Equals(state.Details.Sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase) ||
            AdminLifecycleText.IsAtOrUnder(admin.Account.DistinguishedName, dn) || inside.HoldsAdmin)
        {
            return (AdminErrorCodes.SelfAction, "You can't delete your own account here, or an OU it's in.", "the admin's own account");
        }

        if (actions.IsAdminGroup(kind, state.Details.Summary.SamAccountName, dn) || inside.HoldsAdminGroup)
        {
            return (AdminErrorCodes.SelfAction, "The group that runs the directory admin console is " + (inside.HoldsAdminGroup ? "inside it" : "this one") + ", so SHIP doesn't delete it.",
                "the admin group");
        }

        if (protectedFromDeletion == true)
        {
            return (AdminLifecycleErrorCodes.ProtectedFromDeletion,
                "It's protected from accidental deletion. Clear that first if it really should go.", "protected from accidental deletion");
        }

        if (!inside.Any)
        {
            return null;
        }

        // OUs and containers need the policy's say-so; a user or computer with objects of its own (devices, BitLocker keys)
        // goes with them, as in ADUC, after the same checks and the confirmed count.
        if (AdminObjectText.IsContainer(kind) && !policy.AllowSubtreeDelete)
        {
            return (AdminLifecycleErrorCodes.NotEmpty, "It isn't empty. Move or delete what's inside first.", "not empty, and the policy doesn't allow deleting what's inside");
        }

        if (inside.Truncated)
        {
            return (AdminLifecycleErrorCodes.TooMany,
                $"There are more than {policy.MaxSubtreeDelete} objects inside, more than SHIP deletes in one go. Empty it in smaller steps first.",
                $"more than MaxSubtreeDelete ({policy.MaxSubtreeDelete}) objects inside");
        }

        if (hidden > 0)
        {
            return (AdminErrorCodes.AccessDenied, "Some objects inside it are hidden from you, so SHIP won't delete them unseen. Ask an admin who can see everything inside.",
                $"{hidden} objects inside aren't visible to the admin");
        }

        if (inside.Critical > 0)
        {
            return (AdminErrorCodes.ProtectedAccount, "Something inside is critical to the domain (such as a domain controller), so SHIP won't delete it.", "critical objects inside");
        }

        if (inside.ProtectedAccounts > 0 && !actions.Gate.Policy.AllowProtectedAccounts)
        {
            return (AdminErrorCodes.ProtectedAccount, "Protected accounts or groups (such as Domain Admins members) are inside, and changes to them are turned off on this broker.",
                "protected accounts inside and the policy doesn't allow changing them");
        }

        return inside.ProtectedFromDeletion > 0
            ? (AdminLifecycleErrorCodes.ProtectedFromDeletion,
                $"{inside.ProtectedFromDeletion} object{(inside.ProtectedFromDeletion == 1 ? " inside is" : "s inside are")} protected from accidental deletion. Clear that on each first, or move them out.",
                "objects inside are protected from accidental deletion")
            : null;
    }
}
