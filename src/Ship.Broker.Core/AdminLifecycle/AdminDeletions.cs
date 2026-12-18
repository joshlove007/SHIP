using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// What deleting an object would lose, and whether SHIP would do it: never critical objects, the admin's own account (or an
/// OU it's in) or the admin group; objects protected from accidental deletion only once that's cleared; an OU with objects
/// inside only when the policy allows it, nothing inside is critical or protected from deletion, and there are no more than
/// <see cref="AdminLifecyclePolicy.MaxSubtreeDelete"/>. Counted as the admin sees the directory.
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

        int? childCount = null;
        var truncated = false;
        var protectedChildren = 0;
        var criticalChildren = 0;
        var protectedAccounts = 0;
        var holdsAdminGroup = false;
        var holdsAdmin = false;
        if (AdminObjectText.IsContainer(summary.Kind))
        {
            var subtree = await actions.Directory.ReadSubtreeAsync(admin.Account, state.Id,
                actions.Objects.Rules.Without(AdminObjects.SummaryAttributes), policy.MaxSubtreeDelete, cancellationToken);
            childCount = subtree.Entries.Count;
            truncated = subtree.More;
            foreach (var child in subtree.Entries)
            {
                var entry = child.Entry;
                if (AdminObjects.ToSummary(entry) is not { } item)
                {
                    // Something inside the admin can't make out counts as critical: it isn't deleted blind.
                    criticalChildren++;
                    continue;
                }

                protectedChildren += child.ProtectedFromDeletion == true ? 1 : 0;
                protectedAccounts += item.IsProtected ? 1 : 0;
                holdsAdminGroup |= IsAdminGroup(item.Kind, item.SamAccountName, entry.DistinguishedName);
                var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
                holdsAdmin |= string.Equals(sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase);
                criticalChildren += AdminObjectText.IsCriticalObject(item.Kind, entry.DistinguishedName, sid,
                    item.SamAccountName, entry.Number("userAccountControl"), entry.Flag("isCriticalSystemObject")) ? 1 : 0;
            }
        }

        var hasChildren = childCount > 0 || truncated;
        var inside = new Inside(hasChildren, truncated, protectedChildren, criticalChildren, protectedAccounts, holdsAdminGroup, holdsAdmin);
        var blocker = Blocker(admin, state, policy, protectedFromDeletion, inside);
        var preview = new AdminDeletePreview(
            summary,
            AdminObjectText.ParseLink(dn).Name,
            protectedFromDeletion,
            state.Details.MemberOf.Count,
            state.Details.Group?.MemberCount,
            childCount,
            truncated,
            protectedChildren,
            recycleBin,
            summary.IsProtected || hasChildren || protectedAccounts > 0,
            blocker?.Message,
            policy.AllowSubtreeDelete);
        return new Plan(preview, blocker);
    }

    private (string Code, string Message, string Reason)? Blocker(
        AdminSession admin, AdminObjectState state, AdminLifecyclePolicy policy, bool? protectedFromDeletion, Inside inside)
    {
        var dn = state.Entry.DistinguishedName;
        if (!policy.AllowDelete)
        {
            return (AdminLifecycleErrorCodes.DeleteDisabled, "Deleting objects is turned off in the broker policy.", "deleting is turned off");
        }

        if (actions.Rule(admin, state, needsRecentSignIn: false) is { Code: not AdminErrorCodes.ReauthenticationRequired } refused)
        {
            return refused;
        }

        if (!AdminLifecycleText.IsLifecycleKind(state.Details.Summary.Kind) || AdminLifecycleText.IsInSystemArea(dn))
        {
            return (AdminErrorCodes.WrongKind, "SHIP doesn't delete this kind of object.", "not something SHIP deletes");
        }

        if (string.Equals(state.Details.Sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase) ||
            AdminLifecycleText.IsAtOrUnder(admin.Account.DistinguishedName, dn) || inside.HoldsAdmin)
        {
            return (AdminErrorCodes.SelfAction, "You can't delete your own account here, or an OU it's in.", "the admin's own account");
        }

        if (IsAdminGroup(state.Details.Summary.Kind, state.Details.Summary.SamAccountName, dn) || inside.HoldsAdminGroup)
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

        if (!policy.AllowSubtreeDelete)
        {
            return (AdminLifecycleErrorCodes.NotEmpty, "It isn't empty. Move or delete what's inside first.", "not empty, and the policy doesn't allow deleting what's inside");
        }

        if (inside.Truncated)
        {
            return (AdminLifecycleErrorCodes.TooMany,
                $"There are more than {policy.MaxSubtreeDelete} objects inside, more than SHIP deletes in one go. Empty it in smaller steps first.",
                $"more than MaxSubtreeDelete ({policy.MaxSubtreeDelete}) objects inside");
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

        return inside.Protected > 0
            ? (AdminLifecycleErrorCodes.ProtectedFromDeletion,
                $"{inside.Protected} object{(inside.Protected == 1 ? " inside is" : "s inside are")} protected from accidental deletion. Clear that on each first, or move them out.",
                "objects inside are protected from accidental deletion")
            : null;
    }

    /// <summary>What's inside an OU or container, as far as deleting it goes.</summary>
    private sealed record Inside(bool Any, bool Truncated, int Protected, int Critical, int ProtectedAccounts, bool HoldsAdminGroup, bool HoldsAdmin);

    private bool IsAdminGroup(AdminObjectKind kind, string? samAccountName, string distinguishedName) => actions.IsAdminGroup(kind, samAccountName, distinguishedName);
}
