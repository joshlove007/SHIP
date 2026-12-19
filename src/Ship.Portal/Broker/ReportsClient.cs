using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>Calls for the Reports page's enrollment and usage reports. Passwords about to expire come from the built-in query, and stale accounts from <see cref="HygieneClient"/>.</summary>
internal sealed class ReportsClient(BrokerClient broker, ClientAddress address)
{
    /// <summary>The enrollment report reads each user's methods, so it gets longer than the usual 30 seconds.</summary>
    private static readonly TimeSpan LongCall = TimeSpan.FromMinutes(3);

    public Task<BrokerResult<AdminEnrollmentReport>> EnrollmentAsync(ClaimsPrincipal user, Guid? scope, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminEnrollmentReport>(AdminReportOperations.Enrollment,
            new AdminEnrollmentRequest(ShipClaims.ToSessionRequest(user, address), scope?.ToString("D")), cancellationToken, LongCall);

    public Task<BrokerResult<AdminUsageReport>> UsageAsync(ClaimsPrincipal user, int days, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUsageReport>(AdminReportOperations.Usage, new AdminUsageRequest(ShipClaims.ToSessionRequest(user, address), days), cancellationToken, LongCall);
}
