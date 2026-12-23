using Ship.Channel;

namespace Ship.Portal.Broker;

/// <summary>Calls for "Sign in with Microsoft". The broker checks the ID token and decides who it belongs to; this only carries it.</summary>
internal sealed class EntraSignInClient(BrokerClient broker, Profile.EnrolledAuthenticators enrolled)
{
    public Task<BrokerResult<EntraSignInSettings>> GetSettingsAsync(CancellationToken cancellationToken) =>
        broker.CallAsync<EntraSignInSettings>(EntraOperations.GetSettings, null, cancellationToken);

    public Task<BrokerResult<SignInResult>> SignInAsync(string idToken, string portalSessionId, bool silent, CancellationToken cancellationToken) =>
        broker.CallAsync<SignInResult>(
            EntraOperations.SignIn, new EntraSignInRequest(idToken, EntraSignIn.NonceFor(portalSessionId), portalSessionId, enrolled.Remembered(), silent), cancellationToken);
}
