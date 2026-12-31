using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Profile;

/// <summary>Broker calls for passkeys in My profile. The portal only passes the browser's answer on; the broker checks it.</summary>
internal sealed class PasskeyClient(BrokerClient broker)
{
    public Task<BrokerResult<PasskeyStatus>> GetMineAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<PasskeyStatus>(PasskeyOperations.Mine, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<PasskeySetup>> BeginAddAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<PasskeySetup>(PasskeyOperations.BeginAdd, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<PasskeyStatus>> CompleteAddAsync(ClaimsPrincipal user, string name, string responseJson, string? clientAddress, CancellationToken cancellationToken) =>
        broker.CallAsync<PasskeyStatus>(
            PasskeyOperations.CompleteAdd, new PasskeyAddRequest(ShipClaims.ToSessionRequest(user), name, responseJson), cancellationToken, clientAddress: clientAddress);

    public Task<BrokerResult<PasskeyStatus>> RemoveAsync(ClaimsPrincipal user, string id, string? clientAddress, CancellationToken cancellationToken) =>
        broker.CallAsync<PasskeyStatus>(
            PasskeyOperations.Remove, new PasskeyRemoveRequest(ShipClaims.ToSessionRequest(user), id), cancellationToken, clientAddress: clientAddress);

    /// <summary>For a sign-in waiting for its second step: what the browser needs to use a passkey.</summary>
    public Task<BrokerResult<PasskeySetup>> SignInBeginAsync(string challenge, string portalSessionId, CancellationToken cancellationToken) =>
        broker.CallAsync<PasskeySetup>(PasskeyOperations.SignInBegin, new AuthenticatorChallengeRequest(challenge, portalSessionId), cancellationToken);

    /// <summary>Finishes that sign-in with the passkey's answer; only the broker's answer creates the session.</summary>
    public Task<BrokerResult<SignInResult>> SignInVerifyAsync(string challenge, string portalSessionId, string responseJson, string? clientAddress, CancellationToken cancellationToken) =>
        broker.CallAsync<SignInResult>(
            PasskeyOperations.SignInVerify, new PasskeySignInRequest(challenge, portalSessionId, responseJson), cancellationToken, clientAddress: clientAddress);

    /// <summary>What to tell the user when a change didn't work (session and re-sign-in cases are handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            PasskeyErrorCodes.Disabled or PasskeyErrorCodes.NotAccepted or PasskeyErrorCodes.TooMany or PasskeyErrorCodes.Unavailable or PasskeyErrorCodes.SecondFactorRequired
                when result.ErrorMessage is { Length: > 0 } message => message,
            _ => Components.Common.ShipText.DescribeForEveryone(result.ErrorCode, "That didn't work. Try again in a moment."),
        };
    }
}
