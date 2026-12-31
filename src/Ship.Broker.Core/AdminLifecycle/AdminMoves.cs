using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// The one way the console moves an object, for Move (an object's page and an OU's Contents tab, <see cref="AdminMoveOperation"/>)
/// and the Move bulk action: what keeps an object where it is (objects SHIP never changes, protected ones as the policy says,
/// the wrong kind or place, something inside an OU, the DN <c>Admin:Group</c> uses, protection from accidental deletion) and
/// one modify DN as the admin. Callers read the objects as the admin and decide about the admin's own account.
/// </summary>
public sealed class AdminMoves(AdminLifecycleActions actions)
{
    private const string Action = "move";

    /// <summary>The most objects one move takes (<see cref="AdminLifecyclePolicy.MaxBulkMove"/>). Throws when the section can't be used.</summary>
    public int MaxObjects => actions.Policy.MaxBulkMove;

    /// <summary>Why nothing can be moved into <paramref name="destination"/>, or null.</summary>
    public async Task<string?> DestinationProblemAsync(AdminSession admin, AdminObjectState destination, CancellationToken cancellationToken) =>
        await actions.PlaceProblemAsync(admin, destination, cancellationToken) ?? AdminLifecycleText.DestinationProblem(destination);

    /// <summary>For an OU or container, what's inside it that matters for moving it (<see cref="AdminLifecycleActions.InsideRuleAsync"/>).</summary>
    public async Task<AdminLifecycleActions.InsideRule> InsideAsync(AdminSession admin, AdminObjectState state, CancellationToken cancellationToken) =>
        await actions.PlaceProblemAsync(admin, state, cancellationToken) is null
            ? await actions.InsideRuleAsync(admin, state, cancellationToken)
            : new AdminLifecycleActions.InsideRule(null, false, false);

    /// <summary>
    /// Why <paramref name="state"/> stays where it is (code, message for the admin, reason for the log), or null when it can
    /// move; <c>AlreadyThere</c> when it's in <paramref name="destination"/> already. Nothing is logged or changed.
    /// </summary>
    public async Task<((string Code, string Message, string Reason)? Skip, bool AlreadyThere)> CheckAsync(
        AdminSession admin, AdminObjectState state, AdminLifecycleActions.InsideRule inside, AdminObjectState destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(inside);
        ArgumentNullException.ThrowIfNull(destination);
        var dn = state.Entry.DistinguishedName;
        var destinationDn = destination.Entry.DistinguishedName;
        if (actions.Rule(admin, state, needsRecentSignIn: false) is { } refused)
        {
            return (refused, false);
        }

        if (await actions.PlaceProblemAsync(admin, state, cancellationToken) is { } elsewhere)
        {
            return ((AdminErrorCodes.WrongKind, elsewhere, "not in the domain partition"), false);
        }

        if (!AdminLifecycleText.IsLifecycleKind(state.Details.Summary.Kind) || AdminLifecycleText.IsInSystemArea(dn))
        {
            return ((AdminErrorCodes.WrongKind, "SHIP doesn't move this kind of object.", "not something SHIP moves"), false);
        }

        if (inside.Refusal is { } insideRefused)
        {
            return (insideRefused, false);
        }

        if (actions.MovesAdminGroup(state))
        {
            return ((AdminErrorCodes.SelfAction,
                "The broker policy finds the admin group by its distinguished name, so moving it would lock every admin out of the console. Change the admin group in Settings first.",
                "it would change the DN Admin:Group uses"), false);
        }

        if (AppAccounts.IsAppOu(dn))
        {
            return ((AdminErrorCodes.WrongKind, AppAccounts.AppOuFixedMessage, "the app accounts OU stays where it is"), false);
        }

        // Also catches an OU named SHIP Apps, with the admin inside, moved up to the domain root.
        if (PutsAdminInAppOu(state, admin, $"{AdminDirectoryText.SplitRdns(dn)[0]},{destinationDn}"))
        {
            return ((AdminErrorCodes.SelfAction, "Accounts in the SHIP Apps OU can't sign in to SHIP, so you can't move yourself into it.",
                "admin tried to move themselves into the app accounts OU"), false);
        }

        if (AdminLifecycleText.IsAtOrUnder(destinationDn, dn))
        {
            return ((BrokerErrorCodes.InvalidRequest, "An OU or container can't go inside itself.", "the destination is inside it"), false);
        }

        if (string.Equals(AdminLifecycleText.Parent(dn), destinationDn, StringComparison.OrdinalIgnoreCase))
        {
            return (null, true);
        }

        switch (await actions.Objects.Directory.IsProtectedFromDeletionAsync(admin.Account, state.Id, cancellationToken))
        {
            case true:
                return ((AdminLifecycleErrorCodes.ProtectedFromDeletion,
                    "It's protected from accidental deletion, which stops moves too. Clear that on its page first if it should move.", "protected from accidental deletion"), false);
            case null:
                // Fail closed: protection SHIP can't read may be there.
                return ((AdminLifecycleErrorCodes.ProtectedFromDeletion,
                    "SHIP couldn't read whether it's protected from accidental deletion (you may not be allowed to read its permissions), so it won't move it.",
                    "protection from accidental deletion can't be read"), false);
        }

        return (null, false);
    }

    /// <summary>Moves it with one modify DN, as the admin, once <see cref="CheckAsync"/> allowed it; recorded as event 7201.</summary>
    public async Task<AdminChangeOutcome> MoveAsync(AdminSession admin, AdminObjectState state, AdminObjectState destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(destination);
        var destinationDn = destination.Entry.DistinguishedName;
        var rdn = AdminDirectoryText.SplitRdns(state.Entry.DistinguishedName)[0];
        var outcome = await actions.Directory.MoveAsync(admin.Account, state.Id, rdn, destinationDn, cancellationToken);
        if (outcome == AdminChangeOutcome.Done)
        {
            actions.Done(admin, Action, AdminLifecycleActions.Label(state), $"moved to {destinationDn}");
        }

        return outcome;
    }

    /// <summary>
    /// Whether giving <paramref name="state"/> the DN <paramref name="newDn"/> (a move or a rename) would leave the admin's own
    /// account in the <c>SHIP Apps</c> OU, which is refused at sign-in: it is the admin, or an OU or container the admin is in.
    /// </summary>
    public static bool PutsAdminInAppOu(AdminObjectState state, AdminSession admin, string newDn)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(newDn);
        if (!IsOrHoldsAdmin(state, admin))
        {
            return false;
        }

        if (AdminSelfChanges.IsSelf(admin, state.Details.Summary.Kind, state.Id, state.Details.Sid))
        {
            return AppAccounts.IsInAppOu(newDn);
        }

        // The admin keeps the part of its DN below the OU, on top of the OU's new DN.
        var mine = AdminDirectoryText.SplitRdns(admin.Account.DistinguishedName);
        var below = mine.Take(mine.Count - AdminDirectoryText.SplitRdns(state.Entry.DistinguishedName).Count);
        return AppAccounts.IsInAppOu(string.Join(',', below.Append(newDn)));
    }

    /// <summary>The admin's own account, or an OU or container it's in.</summary>
    public static bool IsOrHoldsAdmin(AdminObjectState state, AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(admin);
        return AdminSelfChanges.IsSelf(admin, state.Details.Summary.Kind, state.Id, state.Details.Sid) ||
               (AdminObjectText.IsContainer(state.Details.Summary.Kind) && AdminLifecycleText.IsAtOrUnder(admin.Account.DistinguishedName, state.Entry.DistinguishedName));
    }
}
