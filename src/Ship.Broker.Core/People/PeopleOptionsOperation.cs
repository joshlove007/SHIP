using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary><see cref="PeopleOperations.Options"/>: whether people search is on, and how the portal should offer it.</summary>
public sealed class PeopleOptionsOperation(SessionResolver sessions, PeopleGate gate) : IBrokerOperation
{
    public string Name => PeopleOperations.Options;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input, cancellationToken) is null)
        {
            return SessionResolver.InvalidSession(request);
        }

        var policy = gate.Policy;
        return BrokerResponse.Ok(request.Id, new PeopleOptions(policy.Enabled, policy.MinQueryLength, policy.ShowPhotos, policy.ShowOrgChart));
    }
}
