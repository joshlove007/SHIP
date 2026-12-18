using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.BeginSetup"/>: a new secret for the signed-in user to scan, kept by the broker until a
/// code confirms it (<see cref="AuthenticatorConfirmSetupOperation"/>). Nothing is stored yet; an existing authenticator
/// keeps working until then.
/// </summary>
public sealed class AuthenticatorBeginSetupOperation(AuthenticatorGate gate, Authenticators authenticators, PendingSetups setups) : IBrokerOperation
{
    public string Name => AuthenticatorOperations.BeginSetup;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input, "set up", cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        if (setups.Begin(input.PortalSessionId, session.Account.Sid) is not { } setup)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "Too many people are setting up an authenticator right now. Try again in a moment.");
        }

        return BrokerResponse.Ok(request.Id, OtpAuthUri.Setup(setup.Secret, session.Account, authenticators.Policy.Issuer.Trim(), setup.ExpiresAt));
    }
}
