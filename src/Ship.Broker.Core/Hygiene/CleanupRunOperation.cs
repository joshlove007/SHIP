using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary><see cref="AdminHygieneOperations.Run"/>: one run's report, with only the accounts the admin can see.</summary>
public sealed class CleanupRunOperation(CleanupReportOperations reports) : IBrokerOperation
{
    public string Name => AdminHygieneOperations.Run;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => reports.GetAsync(request, cancellationToken);
}
