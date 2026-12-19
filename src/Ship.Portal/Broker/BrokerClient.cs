using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>A broker answer: either a value or an error code from <see cref="BrokerErrorCodes"/>.</summary>
/// <param name="PasswordProblems">
/// When a new password wasn't accepted (<see cref="PasswordQualityErrorCodes.NotAllowed"/> or
/// <see cref="PasswordQualityErrorCodes.Warning"/>): the rules it breaks.
/// </param>
internal sealed record BrokerResult<T>(T? Value, string? ErrorCode, string? ErrorMessage, IReadOnlyList<PasswordProblem>? PasswordProblems = null)
    where T : class
{
    public static BrokerResult<T> From(BrokerResponse response) =>
        response.Success && response.PayloadAs<T>() is { } value
            ? new BrokerResult<T>(value, null, null)
            : new BrokerResult<T>(null, response.ErrorCode ?? BrokerErrorCodes.BrokerError, response.ErrorMessage, PasswordProblemsOf(response));

    private static IReadOnlyList<PasswordProblem>? PasswordProblemsOf(BrokerResponse response)
    {
        if (response.ErrorCode is not (PasswordQualityErrorCodes.NotAllowed or PasswordQualityErrorCodes.Warning))
        {
            return null;
        }

        try
        {
            return response.PayloadAs<PasswordQualityReport>()?.Problems;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }
}

/// <summary>Typed calls to the broker. Never throws for broker problems; they come back as error codes.</summary>
internal sealed class BrokerClient(BrokerHub hub, Profile.EnrolledAuthenticators enrolled)
{
    public Task<BrokerResult<SignInResult>> SignInWithPasswordAsync(string username, string password, string portalSessionId, CancellationToken cancellationToken) =>
        CallAsync<SignInResult>(
            BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, password, portalSessionId, enrolled.Remembered()), cancellationToken);

    public Task<BrokerResult<UserProfile>> GetMyProfileAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        CallAsync<UserProfile>(BrokerOperations.GetMyProfile, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<PasswordPolicy>> GetPasswordPolicyAsync(CancellationToken cancellationToken) =>
        CallAsync<PasswordPolicy>(BrokerOperations.GetPasswordPolicy, null, cancellationToken);

    /// <summary>The rules for the signed-in user's own new password: their fine-grained password policy's, or the domain's.</summary>
    public Task<BrokerResult<OwnPasswordPolicy>> GetOwnPasswordPolicyAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        CallAsync<OwnPasswordPolicy>(PasswordPolicyOperations.Own, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<PasswordChangeResult>> ChangePasswordAsync(
        string username, string currentPassword, string newPassword, string? clientAddress, CancellationToken cancellationToken) =>
        CallAsync<PasswordChangeResult>(BrokerOperations.ChangePassword, new PasswordChangeRequest(username, currentPassword, newPassword), cancellationToken, clientAddress: clientAddress);

    /// <summary>For feature clients (registration, admin, ...) that wrap their own operations.</summary>
    /// <param name="timeout">How long to wait for the answer, for operations that wait on something slow (such as a mail server).</param>
    /// <param name="clientAddress">The browser's IP address (<see cref="ClientAddress"/>), for changes the account's owner is told about.</param>
    internal async Task<BrokerResult<T>> CallAsync<T>(string operation, object? payload, CancellationToken cancellationToken, TimeSpan? timeout = null, string? clientAddress = null)
        where T : class
    {
        try
        {
            return BrokerResult<T>.From(await hub.SendAsync(operation, payload, cancellationToken, timeout, clientAddress));
        }
        catch (BrokerUnavailableException ex)
        {
            return new BrokerResult<T>(null, BrokerErrorCodes.Unavailable, ex.Message);
        }
    }
}
