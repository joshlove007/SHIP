using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AppTiles;

/// <summary>
/// <see cref="AppTileOperations.OfUser"/>: the tiles someone would see on their Home, for an admin. The user is read as the
/// admin first; which groups they're in is checked the same way as for their own Home.
/// </summary>
public sealed class AppTilesOfUserOperation(
    AdminGate gate, AdminActions actions, AppTileVisibility visibility, IOptionsMonitor<AppTilesPolicy> policy) : IBrokerOperation
{
    public string Name => AppTileOperations.OfUser;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (await actions.ReadUserAsync(admin, target, cancellationToken) is not { } user)
        {
            return AdminActions.NotFound(request);
        }

        if (policy.CurrentOrNull() is not { } current)
        {
            return BrokerResponse.Fail(request.Id, AppTileErrorCodes.Unavailable, "The apps can't be shown right now.");
        }

        var account = new DirectoryAccount(user.Summary.Sid, user.Summary.SamAccountName, user.Summary.UserPrincipalName,
            user.Summary.DisplayName, user.DistinguishedName, user.Summary.Enabled, user.Summary.Id);
        return BrokerResponse.Ok(request.Id, new AppTileList(await visibility.VisibleAsync(account, current, current.Tiles, cancellationToken)));
    }
}
