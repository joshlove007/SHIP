using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary><see cref="AdminQueryOperations.Export"/>: every result of a query, for a CSV download, audited as an export, in parts (<see cref="QueryExports"/>).</summary>
internal sealed class QueryExportOperation(QueryRunner runner) : IBrokerOperation
{
    public string Name => AdminQueryOperations.Export;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => runner.HandleAsync(request, export: true, cancellationToken);
}
