using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Reports;

/// <summary><see cref="AdminReportOperations.Usage"/>: SHIP's sign-ins, resets, new accounts and methods set up per day.</summary>
public sealed class UsageReportOperation(ReportActions reports) : IBrokerOperation
{
    public string Name => AdminReportOperations.Usage;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => reports.UsageAsync(request, cancellationToken);
}
