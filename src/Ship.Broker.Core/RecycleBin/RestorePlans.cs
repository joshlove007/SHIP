using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>
/// What restoring a deleted object would do, checked the same way for the preview and again for the restore itself: SHIP
/// never restores critical objects, protected ones follow <see cref="AdminPolicy.AllowProtectedAccounts"/>, every restore needs a
/// recent sign-in, a recycled object can't come back, nor one whose username or sign-in name another account uses now. By default it
/// goes back to its last known parent: an OU or container the admin can read that SHIP puts objects in, or, when that OU was
/// deleted too, behind the deleted OUs it was in (outermost first), restored before it.
/// </summary>
public sealed class RestorePlans(RecycleBinActions actions, IAdminLifecycleDirectory names, AdminGroupRoutes routes)
{
    /// <param name="Parent">Where it goes by default, read as the admin (the live OU at the top of <paramref name="DeletedParents"/>).</param>
    /// <param name="DeletedParents">The deleted OUs restored before it, outermost first.</param>
    /// <param name="ParentProblem">Why it can't go back where it was, or null.</param>
    /// <param name="NameTaken">Something in <paramref name="Parent"/> has its name.</param>
    /// <param name="Blocker">Why SHIP won't restore it at all (code, message, reason for the log), or null.</param>
    /// <param name="ProtectedOrAdmin">It's protected, or restoring it can make a SHIP admin; only for what the dialog says.</param>
    public sealed record Plan(
        DeletedObject Target,
        AdminObjectState? Parent,
        IReadOnlyList<DeletedObject> DeletedParents,
        string? ParentProblem,
        bool NameTaken,
        (string Code, string Message, string Reason)? Blocker,
        bool ProtectedOrAdmin)
    {
        public AdminRestorePreview ToPreview() =>
            new(Target.Item, Parent?.Details.Summary, [.. DeletedParents.Select(parent => parent.Item)], ParentProblem, NameTaken, NeedsRecentSignIn: true, Blocker?.Message, ProtectedOrAdmin);
    }

    public async Task<Plan> PlanAsync(AdminSession admin, DeletedObject target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        var item = (await actions.WithParentsAsync(admin, [target.Item], cancellationToken))[0];
        target = target with { Item = item };
        var blocker = await BlockerAsync(admin, target, cancellationToken);
        var (parent, chain, problem) = await WhereAsync(admin, target, cancellationToken);
        var nameTaken = parent is not null && chain.Count == 0 && await IsNameTakenAsync(admin, parent, item.Name, cancellationToken);
        var protectedOrAdmin = item.IsProtected || (blocker is null && await MakesAdminAsync(admin, target, cancellationToken));
        return new Plan(target, parent, chain, problem, nameTaken, blocker, protectedOrAdmin);
    }

    // Restoring puts the memberships back, so an object that was in the admin group (directly or through groups) comes back
    // an admin, and the admin group itself comes back with its members. Whatever can't be told counts as yes.
    private async Task<bool> MakesAdminAsync(AdminSession admin, DeletedObject target, CancellationToken cancellationToken)
    {
        var item = target.Item;
        if (item.Kind == AdminObjectKind.OrganizationalUnit)
        {
            return false;
        }

        if (item.Kind == AdminObjectKind.Group &&
            actions.Gate.Policy.IsAdminGroup(item.SamAccountName, $"{AdminLifecycleText.Rdn("CN", item.Name)},{target.ParentLink?.DistinguishedName}"))
        {
            return true;
        }

        var hidden = actions.Objects.Rules.NeverRead;
        if (hidden.Contains("memberOf") || hidden.Contains("primaryGroupID") ||
            await actions.Directory.ReadDeletedMemberOfAsync(admin.Account, item.Id, target.Entry.DistinguishedName, cancellationToken) is not { } memberOf)
        {
            return true;
        }

        var links = memberOf.Select(AdminObjectText.ParseLink).ToList();
        if (links.Any(link => link.Id is null))
        {
            return true;
        }

        var groups = links.Select(link => link.Id!.Value.ToString("D")).ToList();

        // The primary group is never in memberOf.
        if (target.Entry.Number("primaryGroupID") is { } rid && AdminObjectText.SidText(target.Entry.Bytes("objectSid")) is { } sid)
        {
            groups.Add($"{sid[..sid.LastIndexOf('-')]}-{rid}");
        }

        return await routes.AnyLeadsToAdminsAsync(admin, groups, cancellationToken);
    }

    /// <summary>Why nothing can be restored into <paramref name="destination"/>, or null.</summary>
    public static string? DestinationProblem(AdminObjectState destination) => AdminLifecycleText.DestinationProblem(destination);

    /// <summary>Whether something directly in <paramref name="parent"/> has the name <paramref name="name"/>, as the admin can see.</summary>
    public async Task<bool> IsNameTakenAsync(AdminSession admin, AdminObjectState parent, string name, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(parent);
        var attributes = actions.Objects.Rules.Without(["objectGUID", "name"]);
        var search = new AdminEntrySearch(parent.Id, false, AdminObjectFilter.Any, name, false, true, null, $"(name={LdapFilter.Escape(name)})", attributes, 50);
        var found = await actions.Objects.Directory.SearchAsync(admin.Account, search, cancellationToken);
        // The filter asks for the exact name; when the policy hides name, every match counts.
        return found.More || (attributes.Contains("name", StringComparer.OrdinalIgnoreCase)
            ? found.Entries.Any(entry => string.Equals(entry.Text("name"), name, StringComparison.OrdinalIgnoreCase))
            : found.Entries.Count > 0);
    }

    private async Task<(string Code, string Message, string Reason)?> BlockerAsync(AdminSession admin, DeletedObject target, CancellationToken cancellationToken)
    {
        var item = target.Item;
        if (!actions.Policy.AllowRestore)
        {
            return (RecycleBinErrorCodes.RestoreDisabled, "Restoring deleted objects is turned off in the broker policy.", "restoring is turned off");
        }

        if (!item.Restorable)
        {
            return (RecycleBinErrorCodes.Recycled, "It's been recycled: it was deleted longer ago than the forest keeps deleted objects, so Active Directory can't restore it.",
                "recycled");
        }

        if (item.IsCritical)
        {
            return (AdminErrorCodes.ProtectedAccount, "SHIP never restores this object. It's critical to the domain (for example krbtgt or a domain controller).", "critical object");
        }

        if (item.IsProtected && !actions.Gate.Policy.AllowProtectedAccounts)
        {
            return (AdminErrorCodes.ProtectedAccount, "Changes to protected accounts and groups (such as Domain Admins) are turned off on this broker.",
                "protected object (adminCount=1) and the policy doesn't allow it");
        }

        var upn = target.Entry.Text("userPrincipalName");
        if ((item.SamAccountName is not null || upn is not null) && await names.IsNameTakenAsync(new AdminLifecycle.AdminNameCheck(item.SamAccountName, upn, item.Id), cancellationToken))
        {
            return (AdminLifecycleErrorCodes.NameTaken,
                $"Another account now uses its username or sign-in name ({item.SamAccountName ?? upn}). Rename that one first if this one should come back.",
                "its username or sign-in name is in use");
        }

        return null;
    }

    private async Task<(AdminObjectState? Parent, IReadOnlyList<DeletedObject> Chain, string? Problem)> WhereAsync(
        AdminSession admin, DeletedObject target, CancellationToken cancellationToken)
    {
        var chain = new List<DeletedObject>();
        var link = target.ParentLink;
        for (var depth = 0; ; depth++)
        {
            if (link is not { Id: { } id })
            {
                return (null, [], "SHIP can't tell where it was. Choose where it goes.");
            }

            if (!RecycleBinText.IsDeletedDn(link.DistinguishedName))
            {
                if (await actions.Objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is not { } state)
                {
                    return (null, [], "The OU it was in doesn't exist anymore, or you can't see it. Choose where it goes.");
                }

                if (DestinationProblem(state) is { } problem)
                {
                    return (null, [], $"It was in {state.Details.Summary.Name}. {problem} Choose where it goes.");
                }

                if (chain.Count > 0 && await IsNameTakenAsync(admin, state, chain[0].Item.Name, cancellationToken))
                {
                    return (null, [], $"The OU it was in, {chain[0].Item.Name}, was deleted too, and {state.Details.Summary.Name} has something with that name again. Choose where it goes.");
                }

                return (state, chain, null);
            }

            if (depth >= RecycleBinText.MaxDeletedParents)
            {
                return (null, [], $"It was in OUs nested more than {RecycleBinText.MaxDeletedParents} deep that were deleted too. Choose where it goes.");
            }

            var parent = await actions.ReadDeletedAsync(admin, id, cancellationToken);
            if (parent is not { Item: { Kind: AdminObjectKind.OrganizationalUnit, IsCritical: false } })
            {
                return (null, [], $"The OU it was in, {RecycleBinText.LiveName(link.DistinguishedName)}, was deleted too, and SHIP can't restore it. Choose where it goes.");
            }

            if (!parent.Item.Restorable)
            {
                return (null, [], $"The OU it was in, {parent.Item.Name}, was deleted too and has been recycled, so it can't come back. Choose where it goes.");
            }

            if (chain.Any(known => known.Item.Id == parent.Item.Id))
            {
                return (null, [], "SHIP can't tell where it was. Choose where it goes.");
            }

            chain.Insert(0, parent);
            link = parent.ParentLink;
        }
    }
}
