using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>Calls for the stale accounts page and the reports of scheduled cleanup runs. Acting on stale accounts goes through <see cref="QueriesClient"/>'s bulk actions.</summary>
internal sealed class HygieneClient(BrokerClient broker, ClientAddress address)
{
    /// <summary>Listing reads the whole domain and may ask every domain controller, so it gets longer than the usual 30 seconds.</summary>
    private static readonly TimeSpan LongCall = TimeSpan.FromMinutes(2);

    public Task<BrokerResult<AdminStaleResult>> StaleAsync(ClaimsPrincipal user, StaleFilter filter, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminStaleResult>(AdminHygieneOperations.Stale,
            new AdminStaleRequest(ShipClaims.ToSessionRequest(user, address), filter.InactiveDays, filter.NeverSignedInDays, filter.IncludeExpired,
                filter.Users, filter.Computers, filter.IncludeDisabled),
            cancellationToken, LongCall);

    public Task<BrokerResult<AdminCleanupRunList>> RunsAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminCleanupRunList>(AdminHygieneOperations.Runs, ShipClaims.ToSessionRequest(user, address), cancellationToken);

    public Task<BrokerResult<AdminCleanupRun>> RunAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminCleanupRun>(AdminHygieneOperations.Run, new AdminCleanupRunRequest(ShipClaims.ToSessionRequest(user, address), id), cancellationToken, LongCall);
}

/// <summary>What the stale accounts page asks for; nulls take the cleanup settings' values.</summary>
public sealed record StaleFilter(int? InactiveDays = null, int? NeverSignedInDays = null, bool? IncludeExpired = null, bool Users = true, bool Computers = true, bool IncludeDisabled = false)
{
    /// <summary>Tells two filters apart, so the page can drop results for one it has moved on from.</summary>
    public string Key => $"{InactiveDays}|{NeverSignedInDays}|{IncludeExpired}|{Users}|{Computers}|{IncludeDisabled}";
}
