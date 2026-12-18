using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary><see cref="AdminQueryOperations.Catalog"/>: the queries an admin can run and what the builder and bulk actions offer.</summary>
internal sealed class QueryCatalogOperation(QueryAccess access, QueryCatalog catalog) : IBrokerOperation
{
    public string Name => AdminQueryOperations.Catalog;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, policy, refusal) = await access.EnterAsync(request, input, QueryAccess.Need.Queries, cancellationToken);
        return refusal ?? BrokerResponse.Ok(request.Id, await catalog.BuildAsync(request, admin!, policy!, cancellationToken));
    }
}
