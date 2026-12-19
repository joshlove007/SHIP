using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>Calls for finishing setup (the first admin group). The broker decides who may; the portal only asks.</summary>
internal sealed class SetupClient(BrokerClient broker, ClientAddress address)
{
    public Task<BrokerResult<SetupStatus>> GetStatusAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<SetupStatus>(SetupOperations.Status, ShipClaims.ToSessionRequest(user, address), cancellationToken);

    public Task<BrokerResult<SettingsDirectorySearchResult>> SearchGroupsAsync(ClaimsPrincipal user, string? query, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsDirectorySearchResult>(
            SetupOperations.SearchGroups, new SetupGroupSearchRequest(ShipClaims.ToSessionRequest(user, address), query), cancellationToken);

    public Task<BrokerResult<SetupClaimAdminResult>> ClaimAdminAsync(ClaimsPrincipal user, string group, CancellationToken cancellationToken) =>
        broker.CallAsync<SetupClaimAdminResult>(
            SetupOperations.ClaimAdmin, new SetupClaimAdminRequest(ShipClaims.ToSessionRequest(user, address), group), cancellationToken);
}
