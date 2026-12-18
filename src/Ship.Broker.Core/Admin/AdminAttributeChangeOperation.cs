using System.Text.RegularExpressions;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminObjectOperations.ChangeAttributes"/>: applies the admin's edits from the "All attributes" tab in one LDAP
/// modify, as the admin, so Active Directory's permissions decide. Every value is checked against the attribute's syntax
/// first, values to remove must still be there, and the audit event lists the attribute names (never the values).
/// </summary>
public sealed partial class AdminAttributeChangeOperation(
    AdminObjectActions actions, AdminAttributeSheets sheets, AdminObjects objects, IAdminAccountDirectory accounts, AdminAccountLocks locks) : IBrokerOperation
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
        var (admin, state, refusal) = await actions.EnterAsync(request, input.Session, target, action, needsRecentSignIn: false, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (!actions.Gate.Policy.AllowAttributeEditing)
        {
            return actions.Refuse(request, admin!, action, state!, AdminErrorCodes.EditingDisabled, "Editing attributes is turned off in the broker policy.", "attribute editing is turned off");
        }

        // As with the Disable button: an admin can't lock themselves out through their own account.
        if (string.Equals(state!.Details.Sid, admin!.Account.Sid, StringComparison.OrdinalIgnoreCase) &&
            input.Changes.FirstOrDefault(change => SelfLockout.Contains(change.Name)) is { } lockout)
        {
            return actions.Refuse(request, admin, action, state, AdminErrorCodes.SelfAction,
                $"You can't change {lockout.Name} on your own account here, so you can't lock yourself out.", $"admin tried to change {lockout.Name} on their own account");
        }

        // Like Rename: the admin group's sAMAccountName is how the policy may find it, so changing it here would shut every
        // admin out of the console.
        if (state!.Details.Summary.Kind == AdminObjectKind.Group && input.Changes.Any(change => change.Name.Equals("sAMAccountName", StringComparison.OrdinalIgnoreCase)) &&
            actions.Gate.Policy.Group?.Trim() is { Length: > 0 } adminGroup && string.Equals(adminGroup, state.Details.Summary.SamAccountName, StringComparison.OrdinalIgnoreCase))
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.SelfAction,
                "This is the group that runs the directory admin console, and the broker policy finds it by this name, so SHIP doesn't change it. Change Admin:Group in Settings first.",
                "the admin group's sAMAccountName, which the policy names it by");
        }

        // Locked from the read to the write, like resets and the Account tab: whether an edit starts a must change at next
        // logon depends on pwdLastSet and the flags as they are, and on whether the user may change their password.
        using var held = await locks.EnterAsync(state!.Id, cancellationToken);
        if (await sheets.ReadAsync(admin!.Account, AdminTarget.FromGuid(state.Id), cancellationToken) is not { } source)
        {
            return actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound);
        }

        var plan = await sheets.PlanAsync(source, input.Changes, async id =>
            await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(id), ["objectGUID"], 1, cancellationToken) is { } entry ? entry.DistinguishedName : null);
        if (plan.Refusal is { } refused)
        {
            return actions.Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
        }

        if (plan.NeedsRecentSignIn && actions.Check(request, admin, state, action, needsRecentSignIn: true) is { } stale)
        {
            return stale;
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
        return await sheets.ReadAsync(admin.Account, AdminTarget.FromGuid(state.Id), cancellationToken) is { } updated
            ? BrokerResponse.Ok(request.Id, sheets.Build(updated))
            : AdminObjectActions.NotFound(request);
    }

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

    /// <summary>What could stop the admin's own account from signing in: account flags, expiry, workstations and logon hours.</summary>
    private static readonly HashSet<string> SelfLockout = new(StringComparer.OrdinalIgnoreCase) { "userAccountControl", "accountExpires", "userWorkstations", "logonHours" };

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
