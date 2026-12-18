using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary><see cref="BrokerOperations.GetMyProfile"/>: the signed-in user's own entry, read as that user.</summary>
public sealed class MyProfileOperation(SessionResolver sessions, IAccountDirectory directory) : IBrokerOperation
{
    public string Name => BrokerOperations.GetMyProfile;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await sessions.ResolveAsync(input, cancellationToken) is { } account
            ? BrokerResponse.Ok(request.Id, await directory.ReadProfileAsUserAsync(account, cancellationToken))
            : SessionResolver.InvalidSession(request);
    }
}
