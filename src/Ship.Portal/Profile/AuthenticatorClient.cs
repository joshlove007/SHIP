using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Profile;

/// <summary>Broker calls for authenticator apps: setting one up in My profile, and the second step of signing in.</summary>
internal sealed class AuthenticatorClient(BrokerClient broker)
{
    public Task<BrokerResult<AuthenticatorStatus>> GetMineAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorStatus>(AuthenticatorOperations.Mine, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<AuthenticatorSetup>> BeginSetupAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorSetup>(AuthenticatorOperations.BeginSetup, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<AuthenticatorSaved>> ConfirmSetupAsync(ClaimsPrincipal user, string code, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorSaved>(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(ShipClaims.ToSessionRequest(user), code), cancellationToken);

    public Task<BrokerResult<AuthenticatorSaved>> NewRecoveryCodesAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorSaved>(AuthenticatorOperations.NewRecoveryCodes, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<AuthenticatorStatus>> RemoveAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorStatus>(AuthenticatorOperations.Remove, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<SignInResult>> SignInVerifyAsync(string challenge, string portalSessionId, string code, CancellationToken cancellationToken) =>
        broker.CallAsync<SignInResult>(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, portalSessionId, code), cancellationToken);

    public Task<BrokerResult<AuthenticatorSetup>> SignInSetupAsync(string challenge, string portalSessionId, CancellationToken cancellationToken) =>
        broker.CallAsync<AuthenticatorSetup>(AuthenticatorOperations.SignInSetup, new AuthenticatorChallengeRequest(challenge, portalSessionId), cancellationToken);

    /// <summary>What to tell the user when a change didn't work (session and re-sign-in cases are handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            BrokerErrorCodes.UnknownOperation => "The SHIP broker on your domain controller needs an update before authenticator apps can be set up.",
            AuthenticatorErrorCodes.InvalidCode or AuthenticatorErrorCodes.Disabled or AuthenticatorErrorCodes.NotSaved or AuthenticatorErrorCodes.Required or
                AuthenticatorErrorCodes.SetupExpired when result.ErrorMessage is { Length: > 0 } message => message,
            _ => Components.Common.ShipText.Describe(result.ErrorCode, "That didn't work. Try again in a moment."),
        };
    }
}
