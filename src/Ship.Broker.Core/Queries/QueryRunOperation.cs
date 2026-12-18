using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary><see cref="AdminQueryOperations.Run"/>: one page of a query's results (or all of them), as the admin.</summary>
internal sealed class QueryRunOperation(QueryRunner runner) : IBrokerOperation
{
    public string Name => AdminQueryOperations.Run;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => runner.HandleAsync(request, export: false, cancellationToken);
}
