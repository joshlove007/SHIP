using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.AdminOverview"/>: every user in the kids' OUs for the console's Family page, read with the
/// broker's rights (like a cleanup report, but only ever inside the kids' OUs, and only for someone who passes the admin
/// console's gate), with what SHIP remembers about each and why it won't manage the ones it won't.
/// </summary>
public sealed class FamilyAdminOverviewOperation(FamilyActions actions) : IBrokerOperation
{
    public string Name => FamilyOperations.AdminOverview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var gate = actions.Gate;
        var (admin, refusal) = await gate.EnterAsync(request, input, asAdmin: true, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var policy = gate.Policy;
        var notes = new List<string>();
        var zone = gate.Zone(policy);
        if (zone is null)
        {
            notes.Add("The time zone in the Family settings isn't one this server knows, so schedules can't be applied until it's fixed.");
        }

        var state = actions.ReadState();
        if (state is null)
        {
            notes.Add("SHIP couldn't read what it remembers about family accounts (family.json), so schedules, extensions and bedtime are stopped. The broker's event log has the details.");
        }

        var ous = new List<AdminObjectSummary>();
        foreach (var ou in policy.Ous)
        {
            var page = await actions.Kids.Directory.SearchAsync([ou], $"(&(objectCategory=organizationalUnit)(distinguishedName={LdapFilter.Escape(ou)}))", ["objectGUID", "name"], 2, cancellationToken);
            if (page.Entries is [var found] && AdminObjects.Id(found) is { } id && AdminDirectoryText.SameDn(found.DistinguishedName, ou))
            {
                var name = found.Text("name") ?? ou;
                ous.Add(new AdminObjectSummary(id, AdminObjectKind.OrganizationalUnit, name, found.DistinguishedName, $"{AdminDirectoryText.ContainerPath(found.DistinguishedName)}/{name}"));
            }
            else
            {
                notes.Add($"The kids' OU {ou} wasn't found.");
            }
        }

        var now = gate.Time.GetUtcNow();
        var (users, more) = await actions.Kids.SearchAsync(policy, parent: null, cancellationToken);
        var kids = new List<FamilyKid>();
        foreach (var kid in users)
        {
            using var item = AuditScope.Item();
            var view = FamilyActions.View(kid, state?.Kids.GetValueOrDefault(kid.Id), policy, zone ?? TimeZoneInfo.Utc, now, admin: true);
            if (await actions.Kids.RefusalAsync(kid, policy, cancellationToken) is { } reason)
            {
                view = view with { Problem = $"SHIP won't manage this account: {reason}." };
            }

            kids.Add(view);
        }

        var policyId = await actions.Kids.PasswordPolicyAsync(policy, cancellationToken);
        return BrokerResponse.Ok(request.Id, new FamilyAdminOverview(
            [.. kids.OrderBy(kid => kid.DisplayName, StringComparer.CurrentCultureIgnoreCase)],
            FamilyMineOperation.Schedules(policy),
            ous,
            string.IsNullOrWhiteSpace(policy.Template) ? null : policy.Template.Trim(),
            string.IsNullOrWhiteSpace(policy.PasswordPolicy) ? null : policy.PasswordPolicy.Trim(),
            policyId,
            policy.ParentAttributeName,
            policy.UsernameScheme.ToString(),
            policy.ParentsCanManage,
            policy.Bedtime,
            policy.MaxExtension,
            zone?.DisplayName ?? policy.TimeZone ?? "UTC",
            notes,
            more));
    }
}
