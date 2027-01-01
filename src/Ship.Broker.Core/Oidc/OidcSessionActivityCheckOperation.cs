using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryFeed;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.CheckSessionActivity"/> (suite contract C30): the portal asks once per call whether the app's proof
/// is the broker's and an admin still has "Keep SHIP sign-ins alive" on for it, so turning it off stops the very next call and a
/// portal that was taken over can't move sessions for an app that never asked.
/// </summary>
public sealed class OidcSessionActivityCheckOperation(IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, DirectoryFeedProofs proofs) : IBrokerOperation
{
    public string Name => OidcOperations.CheckSessionActivity;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcSessionActivityCheckRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } clientId || clientId.Any(char.IsControl) ||
            input.Proof is not { Length: > 0 and <= 256 } proof)
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        if (!proofs.Allows(proof, OidcFeedAuthorizeOperation.SessionActivityProof(clientId)))
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidProof, "That isn't the broker's proof for this app."));
        }

        return Task.FromResult(settings!.Find(clientId) is { SessionActivity: true }
            ? BrokerResponse.Ok(request.Id, new OidcSessionActivityCheckResult(clientId))
            : BrokerResponse.Fail(request.Id, OidcErrorCodes.SessionActivityNotAllowed, "An admin turned \"Keep SHIP sign-ins alive\" off for this app."));
    }
}
