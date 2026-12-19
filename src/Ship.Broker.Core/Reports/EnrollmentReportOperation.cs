using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Reports;

/// <summary><see cref="AdminReportOperations.Enrollment"/>: how many users the admin can see have each method set up.</summary>
public sealed class EnrollmentReportOperation(ReportActions reports) : IBrokerOperation
{
    public string Name => AdminReportOperations.Enrollment;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) => reports.EnrollmentAsync(request, cancellationToken);
}
