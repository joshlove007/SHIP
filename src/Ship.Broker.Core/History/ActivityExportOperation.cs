using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary><see cref="AdminHistoryOperations.ExportActivity"/>: every matching event, for a CSV download. Audited as an export (7501).</summary>
public sealed class ActivityExportOperation(ActivityRunner runner) : IBrokerOperation
{
    public string Name => AdminHistoryOperations.ExportActivity;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => runner.HandleAsync(request, export: true, cancellationToken);
}
