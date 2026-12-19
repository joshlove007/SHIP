using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.AppTiles;

/// <summary><see cref="AppTileOperations.Mine"/>: the tiles the signed-in user may see on Home.</summary>
public sealed partial class AppTilesMineOperation(
    SessionResolver sessions, AppTileVisibility visibility, IOptionsMonitor<AppTilesPolicy> policy, ILogger<AppTilesMineOperation> logger) : IBrokerOperation
{
    public string Name => AppTileOperations.Mine;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        // A section that can't be used (event 3006 or 8007 says why) shows no tiles, and Home carries on without them.
        if (policy.CurrentOrNull() is not { } current)
        {
            LogUnavailable(logger, account.SamAccountName);
            return BrokerResponse.Fail(request.Id, AppTileErrorCodes.Unavailable, "Your apps can't be shown right now.");
        }

        var tiles = await visibility.VisibleAsync(account, current, current.Tiles, cancellationToken);
        return BrokerResponse.Ok(request.Id, new AppTileList(tiles));
    }

    [LoggerMessage(EventId = 8200, Level = LogLevel.Warning,
        Message = "App tiles refused for {Account}: the AppTiles settings in policy.json can't be used, so no tiles are shown.")]
    private static partial void LogUnavailable(ILogger logger, string account);
}
