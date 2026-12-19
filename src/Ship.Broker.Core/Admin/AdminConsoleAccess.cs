namespace Ship.Broker.Core.Admin;

/// <summary>
/// Removing members from a group can take the acting admin out of the admin group when their membership runs through it
/// (they're in the group, nested in the admin group, or the member removed is a group they're in). Rather than predict
/// that from nesting SHIP may not see, the admin's membership is checked again after a removal, the way the DC computes
/// it, and the members are put back when it's gone.
/// </summary>
public sealed class AdminConsoleAccess(IAdminDirectory directory, AdminGate gate, AdminLifecycle.IAdminLifecycleDirectory lifecycle)
{
    /// <summary>
    /// Whether the admin is in the group with <paramref name="groupSid"/>, directly or through other groups, as the DC computes
    /// it; their access to the console may run through it. Unknown (an unreadable SID or token) counts as yes.
    /// </summary>
    public async Task<bool> MayRunThroughAsync(AdminSession admin, string? groupSid, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        try
        {
            return groupSid is null || (await lifecycle.GroupSidsAsync(admin.Account, cancellationToken)).Contains(groupSid);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return true;
        }
    }

    /// <summary>Why a group's type isn't changed when the admin is in it: a distribution group isn't in anyone's sign-in token.</summary>
    public const string GroupTypeMessage =
        "You're a member of this group (perhaps through another group), and changing its type could take away your access to the directory admin console, so SHIP doesn't change it. Ask another admin.";

    /// <summary>What happened to the admin's own access after a removal.</summary>
    public enum Kept
    {
        Yes,
        PutBack,
        NotPutBack,
    }

    /// <summary>Checks the admin is still in the admin group; when not (or it can't be told), runs <paramref name="putBack"/>.</summary>
    public async Task<Kept> AfterRemovalAsync(AdminSession admin, Func<Task<AdminChangeOutcome>> putBack, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(putBack);
        if (gate.Policy.Group?.Trim() is not { Length: > 0 } group)
        {
            return Kept.Yes;
        }

        bool still;
        try
        {
            still = await directory.IsMemberOfGroupAsync(admin.Account, group, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            still = false;
        }

        if (still)
        {
            return Kept.Yes;
        }

        try
        {
            return await putBack() == AdminChangeOutcome.Done ? Kept.PutBack : Kept.NotPutBack;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Kept.NotPutBack;
        }
    }

    public const string PutBackMessage =
        "Removing it would have taken away your access to the directory admin console (your membership of the admin group runs through it), so SHIP put it back. Ask another admin.";

    public const string NotPutBackMessage =
        "Removing it took away your access to the directory admin console (your membership of the admin group ran through it), and SHIP couldn't put it back. Ask another admin to restore it.";
}
