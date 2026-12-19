using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary><see cref="AdminHygieneOperations.Runs"/>: the reports scheduled runs kept, as counts.</summary>
public sealed class CleanupRunsOperation(CleanupReportOperations reports) : IBrokerOperation
{
    public string Name => AdminHygieneOperations.Runs;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => reports.ListAsync(request, cancellationToken);
}
