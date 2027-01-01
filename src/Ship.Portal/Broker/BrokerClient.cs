using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Embedding;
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
internal sealed class BrokerClient(BrokerHub hub, Profile.EnrolledAuthenticators enrolled, SessionRevocations revocations)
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

    /// <summary>
    /// Changes a password with the current one as proof. Once changed, every other SHIP session of the account ends; the one
    /// <paramref name="user"/> is signed in with stays when it's the same account.
    /// </summary>
    public async Task<BrokerResult<PasswordChangeResult>> ChangePasswordAsync(
        string username, string currentPassword, string newPassword, string? clientAddress, ClaimsPrincipal? user, CancellationToken cancellationToken)
    {
        var result = await CallAsync<PasswordChangeResult>(
            BrokerOperations.ChangePassword, new PasswordChangeRequest(username, currentPassword, newPassword), cancellationToken, clientAddress: clientAddress);
        if (result.Value is { } changed)
        {
            revocations.PasswordChanged(changed.Account.Sid, changed.Account.SamAccountName, user);
        }

        return result;
    }

    /// <summary>Uses a "Wasn't me" link: the broker checks it and says whose it was.</summary>
    public Task<BrokerResult<SecureAccountResult>> SecureAccountAsync(string token, CancellationToken cancellationToken) =>
        CallAsync<SecureAccountResult>(SessionOperations.SecureAccount, new SecureAccountRequest(token), cancellationToken);

    // A chunk of a run the broker holds as a plan: later chunks of it go on the plan, not the click's 2 minute pass.
    private static Guid? PlanOf(object? payload) => payload switch
    {
        AdminBulkApplyRequest bulk => bulk.PlanId,
        AdminImportApplyRequest import => import.PlanId,
        _ => null,
    };

    /// <summary>For feature clients (registration, admin, ...) that wrap their own operations.</summary>
    /// <param name="timeout">How long to wait for the answer, for operations that wait on something slow (such as a mail server).</param>
    /// <param name="clientAddress">The browser's IP address (<see cref="ClientAddress"/>), for changes the account's owner is told about.</param>
    internal async Task<BrokerResult<T>> CallAsync<T>(string operation, object? payload, CancellationToken cancellationToken, TimeSpan? timeout = null, string? clientAddress = null)
        where T : class
    {
        // In a Dock host's frame, a sensitive change goes only with the page's own click guard having passed for it.
        if (Embedding.FrameGuard.Of is { Framed: true } guard && Embedding.FramedOperations.IsSensitive(operation) &&
            !await (PlanOf(payload) is { } plan ? guard.TakeForPlanAsync(plan) : guard.TakeAsync()))
        {
            return new BrokerResult<T>(null, Embedding.FrameGuard.Refused, Embedding.FrameGuard.RefusedMessage);
        }

        try
        {
            var response = await hub.SendAsync(operation, payload, cancellationToken, timeout, clientAddress);
            // Refused for want of a confirm: nothing was done, so ask on the page and send the same request again.
            if (!response.Success && ConfirmOnRefusal.IsRefusal(response.ErrorCode) && ConfirmOnRefusal.Current is { } circuit)
            {
                switch (await circuit.AskAsync())
                {
                    case InlineConfirmResult.Confirmed:
                        // The dialog may have stayed open a while: in a frame, the click's pass and what the host is allowed
                        // are checked again before the change goes.
                        if (Embedding.FrameGuard.Of is { Framed: true } framed && Embedding.FramedOperations.IsSensitive(operation) &&
                            !await framed.StillAllowedAsync(PlanOf(payload)))
                        {
                            return new BrokerResult<T>(null, Embedding.FrameGuard.HostLost, Embedding.FrameGuard.HostLostMessage);
                        }

                        response = await hub.SendAsync(operation, payload, cancellationToken, timeout, clientAddress);
                        break;
                    case InlineConfirmResult.Cancelled:
                        return new BrokerResult<T>(null, ConfirmOnRefusal.Cancelled, ConfirmOnRefusal.CancelledMessage);
                }
            }

            return BrokerResult<T>.From(response);
        }
        catch (BrokerUnavailableException ex)
        {
            return new BrokerResult<T>(null, BrokerErrorCodes.Unavailable, ex.Message);
        }
    }
}
