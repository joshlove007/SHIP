using System.Text;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.SetParents"/>: an admin sets who a kid's parents are, as the admin (S4U), in
/// <see cref="FamilyPolicy.ParentAttribute"/>. Each parent is read as the admin by objectGUID and must be a user outside
/// the kids' OUs (a kid is never a parent); <c>manager</c> holds one. The whole list is replaced in one change.
/// </summary>
public sealed class FamilySetParentsOperation(FamilyActions actions, IAdminObjectDirectory objects) : IDirectoryWriteOperation
{
    public string Name => FamilyOperations.SetParents;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<FamilyParentsRequest>(request, out var input) || input.Parents is not { Count: <= FamilyParentsRequest.MaxParents } values ||
            values.Any(value => FamilyActions.ParseKid(value) is null))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        var ids = values.Select(value => FamilyActions.ParseKid(value)!.Value).Distinct().ToList();
        return actions.RunAsync(request, input.Session, input.Kid, asAdmin: true, "set parents", needsRecentSignIn: false, async (change, ct) =>
        {
            var policy = change.Policy;
            BrokerResponse Refuse(string message) => BrokerResponse.Fail(change.Request.Id, AdminErrorCodes.WrongKind, message);
            if (policy.ParentAttribute == FamilyParentLink.Manager && ids.Count > 1)
            {
                return (Refuse("The manager attribute holds one parent. Choose one, or switch the parent link to Secretary in the Family settings."), "more than one parent for manager");
            }

            var dns = new List<string>();
            var names = new List<string>();
            foreach (var id in ids)
            {
                var parent = await objects.ReadAsync(change.Actor.Account, AdminTarget.FromGuid(id), ["objectGUID", "objectClass", "sAMAccountName"], 50, ct);
                var classes = parent?.Texts("objectClass") ?? [];
                if (parent is null || !classes.Contains("user", StringComparer.OrdinalIgnoreCase) || classes.Contains("computer", StringComparer.OrdinalIgnoreCase))
                {
                    return (Refuse("One of the parents isn't a user you can see."), "a parent wasn't found or isn't a user");
                }

                if (id == change.Kid.Id || FamilyKids.InKidOus(parent.DistinguishedName, policy))
                {
                    return (Refuse($"{parent.Text("sAMAccountName") ?? "That account"} is in the kids' OUs, so it can't be a parent."), "a parent is inside the kids' OUs");
                }

                dns.Add(parent.DistinguishedName);
                names.Add(parent.Text("sAMAccountName") ?? parent.DistinguishedName);
            }

            var modification = new AdminModification(policy.ParentAttributeName, [], [.. dns.Select(dn => Encoding.UTF8.GetBytes(dn))], Replace: true);
            var outcome = await objects.ModifyAsync(change.Actor.Account, change.Kid.Id, [modification], permissive: false, ct);
            return outcome == AdminChangeOutcome.Done
                ? (null, names.Count == 0 ? ": none" : $": {string.Join(", ", names)}")
                : FamilyActions.Failed(change.Request, outcome, change.Actor.IsAdmin);
        }, cancellationToken);
    }
}
