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
    AdminObjectActions actions, AdminAttributeSheets sheets, AdminObjects objects, AdminAccountLocks locks, AdminGroupRoutes routes) : IBrokerOperation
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
        var self = AdminSelfChanges.IsSelf(admin!, state!.Details.Sid);
        if (self && input.Changes.FirstOrDefault(change =>
                string.Equals(change.Name, "primaryGroupID", StringComparison.OrdinalIgnoreCase) ||
                (!actions.SelfChanges.Allowed && AdminSelfChanges.LockoutAttributes.Contains(change.Name))) is { } lockout)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.SelfAction,
                $"You can't change {lockout.Name} on your own account here, so you can't lock yourself out.", $"admin tried to change {lockout.Name} on their own account");
        }

        // A group's name and type decide the admin's route into the admin group: Admin:Group finds it by sAMAccountName, and
        // only security groups go in a token. Checked (and written) under the admin's routes lock, taken before the account's.
        var isGroup = state.Details.Summary.Kind == AdminObjectKind.Group;
        var changesType = isGroup && input.Changes.Any(change => string.Equals(change.Name, "groupType", StringComparison.OrdinalIgnoreCase));
        // A name change waits too, so it's checked against the admin group Settings has published, not one being replaced.
        using var routesHeld = isGroup && input.Changes.Any(change => AdminGroupAttributes.Contains(change.Name))
            ? await locks.EnterRoutesAsync(admin!, cancellationToken)
            : null;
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

        // The values the plan and the self guards check are read while holding the account's lock (see AdminAccountLocks).
        using var held = await locks.EnterAsync(state.Id, cancellationToken);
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

        if (plan.NeedsRecentSignIn && actions.Check(request, admin, state, action, needsRecentSignIn: true, ownAccountTab: true) is { } stale)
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
        if (self)
        {
            actions.SelfChanges.Changed(admin, action, confirmed);
        }

        return await sheets.ReadAsync(admin.Account, AdminTarget.FromGuid(state.Id), cancellationToken) is { } updated
            ? BrokerResponse.Ok(request.Id, sheets.Build(updated, editor: admin))
            : AdminObjectActions.NotFound(request);
    }

    /// <summary>What Admin:Group or the token depends on, never changed on the admin group here.</summary>
    private static readonly HashSet<string> AdminGroupAttributes = new(StringComparer.OrdinalIgnoreCase) { "sAMAccountName", "groupType" };

    private bool IsAdminGroup(AdminObjectState group)
    {
        var configured = actions.Gate.Policy.Group?.Trim();
        return !string.IsNullOrEmpty(configured) &&
               (string.Equals(configured, group.Details.Summary.SamAccountName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(configured, group.Entry.DistinguishedName, StringComparison.OrdinalIgnoreCase));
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
