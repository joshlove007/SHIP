using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.AppTiles;

/// <summary>The app tiles the broker lets the signed-in user see. The broker checks the session and group membership on every call.</summary>
internal sealed class AppTilesClient(BrokerClient broker)
{
    public Task<BrokerResult<AppTileList>> GetMineAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        user.Identity?.IsAuthenticated == true
            ? broker.CallAsync<AppTileList>(AppTileOperations.Mine, ShipClaims.ToSessionRequest(user), cancellationToken)
            : Task.FromResult(new BrokerResult<AppTileList>(null, BrokerErrorCodes.InvalidSession, null));
}
