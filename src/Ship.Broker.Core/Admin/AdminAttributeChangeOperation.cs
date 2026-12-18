using System.Text.RegularExpressions;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminObjectOperations.ChangeAttributes"/>: applies the admin's edits from the "All attributes" tab in one LDAP
/// modify, as the admin, so Active Directory's permissions decide. Every value is checked against the attribute's syntax
/// first, values to remove must still be there, and the audit event lists the attribute names (never the values).
/// </summary>
public sealed partial class AdminAttributeChangeOperation(AdminObjectActions actions, AdminAttributeSheets sheets, AdminObjects objects) : IBrokerOperation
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

        if (await sheets.ReadAsync(admin!.Account, AdminTarget.FromGuid(state!.Id), cancellationToken) is not { } source)
        {
            return actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound);
        }

        var plan = await sheets.PlanAsync(source, input.Changes, async id =>
            await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(id), ["objectGUID"], 1, cancellationToken) is { } entry ? entry.DistinguishedName : null);
        if (plan.Refusal is { } refused)
        {
            return actions.Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
        }

        if (plan.NeedsRecentSignIn && actions.Check(request, admin, state, action, needsRecentSignIn: true) is { } stale)
        {
            return stale;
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
