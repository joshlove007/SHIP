using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary><see cref="AuthenticatorOperations.Mine"/>: whether the signed-in user has an authenticator, and what the policy asks of them.</summary>
public sealed class AuthenticatorMineOperation(SessionResolver sessions, AuthenticatorGate gate) : IBrokerOperation
{
    public string Name => AuthenticatorOperations.Mine;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await sessions.ResolveSessionAsync(input, cancellationToken) is { } session
            ? BrokerResponse.Ok(request.Id, await gate.StatusAsync(session, cancellationToken))
            : SessionResolver.InvalidSession(request);
    }
}
