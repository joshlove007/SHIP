using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.SignInSetup"/>: for a sign-in that must set up an authenticator before it can finish,
/// the new secret to scan. Asking again returns the same secret, so reloading the page doesn't invalidate a scanned code.
/// </summary>
public sealed class AuthenticatorSignInSetupOperation(
    SignInChallenges challenges, Authenticators authenticators, IAccountDirectory directory) : IBrokerOperation
{
    public string Name => AuthenticatorOperations.SignInSetup;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorChallengeRequest>(request, out var input) || !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (challenges.Find(input.Challenge, input.PortalSessionId) is not { Setup: true } pending ||
            await directory.FindBySidAsync(pending.Sid, cancellationToken) is not { } account ||
            !AccountPolicy.CanSignIn(account))
        {
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.ChallengeExpired, "That sign-in has expired. Sign in again.");
        }

        // Set up meanwhile (from another browser): this sign-in must give a code from that one instead, so it starts over.
        if ((await authenticators.ReadWithoutSecretAsync(account, cancellationToken)).IsSet)
        {
            challenges.Complete(input.Challenge, pending);
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.ChallengeExpired, "That sign-in has expired. Sign in again.");
        }

        var secret = challenges.SetupSecretFor(pending);
        try
        {
            return BrokerResponse.Ok(request.Id, OtpAuthUri.Setup(secret, account, authenticators.Policy.Issuer.Trim(), pending.ExpiresAt));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret);
        }
    }
}
