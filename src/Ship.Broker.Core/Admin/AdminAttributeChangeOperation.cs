using System.Globalization;
using System.Text.RegularExpressions;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminObjectOperations.ChangeAttributes"/>: applies the admin's edits from the "All attributes" tab in one LDAP
/// modify, as the admin, so Active Directory's permissions decide. Every value is checked against the attribute's syntax
/// first, values to remove must still be there, and the audit event lists the attribute names (never the values).
/// </summary>
public sealed partial class AdminAttributeChangeOperation(
    AdminObjectActions actions, AdminAttributeSheets sheets, AdminObjects objects, AdminGroupRoutes routes, AdminLifecycle.IAdminLifecycleDirectory names,
    IAdminAccountDirectory accounts, AdminConsoleAccess access) : IDirectoryWriteOperation
{
    public string Name => AdminObjectOperations.ChangeAttributes;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminAttributeChangeRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target ||
            !IsValid(input.Changes))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = $"change attributes ({string.Join(", ", input.Changes.Select(change => change.Name))})";
        var (admin, state, refusal) = await actions.EnterAsync(request, input.Session, target, action, needsRecentSignIn: false, ownAccountTab: true, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (!actions.Gate.Policy.AllowAttributeEditing)
        {
            return actions.Refuse(request, admin!, action, state!, AdminErrorCodes.EditingDisabled, "Editing attributes is turned off in the broker policy.", "attribute editing is turned off");
        }

        // As with the Disable button: an admin can't lock themselves out through their own account. With self changes off,
        // nothing that could stop it signing in changes here; the primary group never does.
        var self = AdminSelfChanges.IsSelf(admin!, state!.Id, state.Details.Sid);
        if (self && input.Changes.FirstOrDefault(change =>
                string.Equals(change.Name, "primaryGroupID", StringComparison.OrdinalIgnoreCase) ||
                (!actions.SelfChanges.Allowed && AdminSelfChanges.LockoutAttributes.Contains(change.Name))) is { } lockout)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.SelfAction,
                $"You can't change {lockout.Name} on your own account here, so you can't lock yourself out.", $"admin tried to change {lockout.Name} on their own account");
        }

        // A group's name and type decide the admin's route into the admin group: Admin:Group finds it by sAMAccountName, and
        // only security groups go in a token.
        var isGroup = state.Details.Summary.Kind == AdminObjectKind.Group;
        var changesType = isGroup && input.Changes.Any(change => string.Equals(change.Name, "groupType", StringComparison.OrdinalIgnoreCase));
        if (isGroup && IsAdminGroup(state) && input.Changes.FirstOrDefault(change => AdminGroupAttributes.Contains(change.Name)) is { } named)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.SelfAction,
                $"The broker policy finds the admin group by it, so changing its {named.Name} could lock every admin out of the console. Change the admin group in Settings first.",
                $"it would change the admin group's {named.Name}");
        }

        if (changesType && await routes.KeepsAdminAsync(admin!, [], new HashSet<Guid> { state.Id }, cancellationToken) != true)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.SelfAction,
                "Changing this group's type could take you out of the group that runs the directory admin console (only security groups count), or SHIP can't tell that it wouldn't. Ask another admin.",
                "a groupType change on a group the admin could depend on for the admin group, or that couldn't be told");
        }

        if (await sheets.ReadAsync(admin!.Account, AdminTarget.FromGuid(state!.Id), cancellationToken) is not { } source)
        {
            return actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound);
        }

        var plan = await sheets.PlanAsync(source, input.Changes, async id =>
            await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(id), ["objectGUID"], 1, cancellationToken) is { } entry ? entry.DistinguishedName : null,
            editor: admin);
        if (plan.Refusal is { } refused)
        {
            return actions.Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
        }

        IReadOnlyList<string> confirmed = [];
        if (self)
        {
            var (guarded, risks) = await actions.SelfChanges.AttributeGuardAsync(admin, source, plan.Modifications, input.ConfirmSelfLockout, cancellationToken);
            if (guarded is not null)
            {
                return actions.Refuse(request, admin, action, state, guarded.Code, guarded.Message, guarded.Reason);
            }

            confirmed = risks;
        }

        if (state.Details.Summary.Kind == AdminObjectKind.Group && plan.Modifications.Any(modification => modification.Name.Equals("groupType", StringComparison.OrdinalIgnoreCase)) &&
            await access.MayRunThroughAsync(admin, state.Details.Sid, cancellationToken))
        {
            return actions.Refuse(request, admin, action, state, AdminErrorCodes.SelfAction, AdminConsoleAccess.GroupTypeMessage, "the type of a group the admin is in");
        }

        // A distribution group that's already inside the admin group makes its members admins once it's a security group.
        if (isGroup && state.Details.Group is not { IsSecurity: true } && BecomesSecurity(plan.Modifications) &&
            !actions.Gate.HasStrictRecentSignIn(admin) && await routes.IsInsideAdminsAsync(admin, state, cancellationToken))
        {
            var (code, message, reason) = AdminLifecycleActions.RecentSignInNeeded(admin);
            return actions.Refuse(request, admin, action, state, code, message, reason + " (a security group inside the admin group)");
        }

        if (plan.NeedsRecentSignIn && await actions.CheckAsync(request, admin, state, action, needsRecentSignIn: true, ownAccountTab: true, cancellationToken) is { } stale)
        {
            return stale;
        }

        // A sign-in name that another account uses already (sam@suffix as someone's UPN included) is refused as Rename
        // refuses it: Active Directory doesn't always, and S4U would then find the wrong account, or none.
        var newSam = Added(plan.Modifications, "sAMAccountName");
        var newUpn = Added(plan.Modifications, "userPrincipalName");
        if ((newSam ?? newUpn) is not null && await names.IsNameTakenAsync(new AdminLifecycle.AdminNameCheck(newSam, newUpn, state.Id), cancellationToken))
        {
            return actions.Refuse(request, admin, action, state, AdminLifecycleErrorCodes.NameTaken,
                "Another account already uses that pre-Windows 2000 name or sign-in name. Choose another one.", "the new sAMAccountName or UPN is taken");
        }

        // Like the Account tab: an edit that starts a must change at next logon for a user who may not change their password
        // would leave them unable to sign in.
        if (state.Details.Summary.Kind == AdminObjectKind.User && StartsMustChange(source.Values, plan.Modifications) &&
            await PasswordChangeAllowed.MayChangeAsync(accounts, admin.Account, state.Id, cancellationToken) != true)
        {
            return actions.Refuse(request, admin, action, state, AdminErrorCodes.ConflictingOptions,
                "This would make the user change their password at next logon, but they may not be allowed to change it (\"User cannot change password\", or SHIP couldn't read their permissions), so they couldn't sign in.",
                "the edit starts a must change for a user who may not change their password");
        }

        var outcome = await actions.ApplyAsync(admin, action, state,
            () => objects.Directory.ModifyAsync(admin.Account, state.Id, plan.Modifications, permissive: false, cancellationToken));
        if (outcome != AdminChangeOutcome.Done)
        {
            return actions.Failed(request, admin, action, state, outcome);
        }

        actions.Done(admin, action, state);
        if (self)
        {
            actions.SelfChanges.Changed(admin, action, confirmed);
            // Acting as the admin from here on (S4U) needs their new names.
            admin = admin with { Account = admin.Account with { SamAccountName = newSam ?? admin.Account.SamAccountName, UserPrincipalName = newUpn ?? admin.Account.UserPrincipalName } };
        }

        // The change is made: if it can't be read back now, say it was saved rather than that it failed.
        AdminSheetSource? updated;
        try
        {
            updated = await sheets.ReadAsync(admin.Account, AdminTarget.FromGuid(state.Id), cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            updated = null;
        }

        return updated is not null
            ? BrokerResponse.Ok(request.Id, sheets.Build(updated, editor: admin))
            : BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable, "The change was saved, but SHIP couldn't read it back. Reload the page to see it.");
    }

    /// <summary>Whether the edit can turn a group into a security group: groupType changes to a value with the security bit, or one that can't be read.</summary>
    private static bool BecomesSecurity(IReadOnlyList<AdminModification> modifications) =>
        modifications.Any(modification => string.Equals(modification.Name, "groupType", StringComparison.OrdinalIgnoreCase)) &&
        (!long.TryParse(Added(modifications, "groupType"), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var type) ||
            AdminObjectText.IsSecurityGroup(type));

    /// <summary>The single value a modification adds, or null when it adds none.</summary>
    private static string? Added(IReadOnlyList<AdminModification> modifications, string name) =>
        modifications.FirstOrDefault(modification => string.Equals(modification.Name, name, StringComparison.OrdinalIgnoreCase)) is { Add: [var value, ..] }
            ? System.Text.Encoding.UTF8.GetString(value)
            : null;

    /// <summary>What Admin:Group or the token depends on, never changed on the admin group here.</summary>
    private static readonly HashSet<string> AdminGroupAttributes = new(StringComparer.OrdinalIgnoreCase) { "sAMAccountName", "groupType" };

    private bool IsAdminGroup(AdminObjectState group) => actions.Gate.Policy.IsAdminGroup(group.Details.Summary.SamAccountName, group.Entry.DistinguishedName);

    /// <summary>
    /// Whether the modifications make "must change password at next logon" count when it didn't: pwdLastSet becomes 0 or
    /// "Password never expires" is turned off with one pending. Judged on the values as they'll be written (the editor
    /// writes 00 or +0 as 0). A pwdLastSet SHIP can't read counts as maybe pending, and flags it can't read as expiring.
    /// </summary>
    internal static bool StartsMustChange(AdminEntry values, IReadOnlyList<AdminModification> modifications)
    {
        ArgumentNullException.ThrowIfNull(values);
        ArgumentNullException.ThrowIfNull(modifications);
        if (!modifications.Any(change => change.Name.Equals("userAccountControl", StringComparison.OrdinalIgnoreCase) || change.Name.Equals("pwdLastSet", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        string? Now(string name) => values.Text(name);
        string? After(string name) => modifications.FirstOrDefault(change => change.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) is { } change
            ? (change.Add.Count > 0 ? System.Text.Encoding.UTF8.GetString(change.Add[0]) : null)
            : Now(name);
        static bool Counts(string? pwdLastSet, string? flags) =>
            (pwdLastSet is null || pwdLastSet.Trim() == "0") &&
            !(long.TryParse(flags, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var value) && (value & 0x10000) != 0);
        return Counts(After("pwdLastSet"), After("userAccountControl")) && !Counts(Now("pwdLastSet"), Now("userAccountControl"));
    }


    /// <summary>The shape of a list of edits from the portal: bounded, one edit per attribute, attribute names that look like LDAP names, no NULs.</summary>
    internal static bool IsValid(IReadOnlyList<AdminAttributeEdit>? changes)
    {
        if (changes is not { Count: > 0 and <= AdminAttributeChangeRequest.MaxChanges } ||
            changes.Any(change => change is null || change.Name is null || !AttributeName().IsMatch(change.Name) || change.Remove is null || change.Add is null) ||
            changes.Select(change => change.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != changes.Count)
        {
            return false;
        }

        var values = changes.SelectMany(change => change.Remove.Concat(change.Add)).ToList();
        return values.Count <= AdminAttributeChangeRequest.MaxValues &&
               values.All(value => value is { Length: <= AdminAttributeChangeRequest.MaxValueLength } && !value.Contains('\0', StringComparison.Ordinal));
    }

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();
}
