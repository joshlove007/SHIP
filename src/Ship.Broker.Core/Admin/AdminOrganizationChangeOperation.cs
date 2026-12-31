using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminAccountOperations.ChangeOrganization"/>: applies edits to a user's organization, telephone and address
/// attributes in one LDAP modify, as the admin, with the same checks as the All attributes tab (values to remove must still be
/// there, values fit the attribute, the manager is picked by objectGUID and looked up as the admin). The audit event lists
/// the attribute names, never the values.
/// </summary>
public sealed class AdminOrganizationChangeOperation(AdminObjectActions actions, AdminObjects objects, AdminAttributeSheets sheets, AdminOrganizationTabs tabs) : IDirectoryWriteOperation
{
    public string Name => AdminAccountOperations.ChangeOrganization;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminOrganizationChangeRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target ||
            !AdminAttributeChangeOperation.IsValid(input.Changes) || !input.Changes.All(change => AdminOrganizationTabs.IsEditable(change.Name)))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = $"change organization ({string.Join(", ", input.Changes.Select(change => change.Name))})";
        var (admin, state, refusal) = await actions.EnterAsync(request, input.Session, target, action, needsRecentSignIn: false, ownAccountTab: true, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (state!.Details.Summary.Kind != AdminObjectKind.User)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.WrongKind, "That isn't a user account.", "not a user");
        }

        if (await sheets.ReadAsync(admin!.Account, AdminTarget.FromGuid(state.Id), cancellationToken, AdminOrganizationTabs.Attributes) is not { } source)
        {
            return actions.Failed(request, admin, action, state, AdminChangeOutcome.NotFound);
        }

        var plan = await sheets.PlanAsync(source, input.Changes, async id =>
            await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(id), ["objectGUID"], 1, cancellationToken) is { } entry ? entry.DistinguishedName : null,
            curated: true, editor: admin);
        if (plan.Refusal is { } refused)
        {
            return actions.Refuse(request, admin, action, state, refused.Code, refused.Message, refused.Reason);
        }

        if (plan.NeedsRecentSignIn && await actions.CheckAsync(request, admin, state, action, needsRecentSignIn: true, ownAccountTab: true, cancellationToken) is { } stale)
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
        if (actions.SelfChanges.Applies(admin, state.Id, state.Details.Sid))
        {
            actions.SelfChanges.Changed(admin, action, []);
        }

        // The change is made: if it can't be read back now, say it was saved rather than that it failed (or isn't there).
        AdminOrganizationTab? updated;
        try
        {
            updated = (await tabs.ReadAsync(admin, AdminTarget.FromGuid(state.Id), cancellationToken))?.Tab;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            updated = null;
        }

        return updated is not null
            ? BrokerResponse.Ok(request.Id, updated)
            : BrokerResponse.Fail(request.Id, AdminErrorCodes.SavedButUnreadable, "The change was saved, but SHIP couldn't read it back. Reload the page to see it.");
    }
}
