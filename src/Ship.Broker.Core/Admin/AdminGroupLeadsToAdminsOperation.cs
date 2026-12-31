using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminObjectOperations.LeadsToAdmins"/>: <see cref="AdminGroupRoutes.AddsAdminsAsync"/> for one group.</summary>
public sealed class AdminGroupLeadsToAdminsOperation(AdminGate gate, AdminObjects objects, AdminGroupRoutes routes) : IBrokerOperation
{
    public string Name => AdminObjectOperations.LeadsToAdmins;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        return await objects.ReadAsync(admin.Account, target, cancellationToken) is { Details.Summary.Kind: AdminObjectKind.Group } group
            ? BrokerResponse.Ok(request.Id, new AdminGroupRoute(await routes.AddsAdminsAsync(admin, group, cancellationToken)))
            : AdminObjectActions.NotFound(request);
    }
}
