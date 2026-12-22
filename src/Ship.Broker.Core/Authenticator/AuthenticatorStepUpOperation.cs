using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.StepUp"/>: checks a current code from the signed-in user's own authenticator app, which
/// the portal asks for before a sensitive change made inside a home portal's frame. Only codes from the app count (a recovery
/// code is for getting in, not for this), each works once, and wrong ones count towards the sign-in pause. Nothing is stored.
/// </summary>
public sealed partial class AuthenticatorStepUpOperation(
    SessionResolver sessions, Authenticators authenticators, AuthenticatorThrottle throttle, TimeProvider timeProvider, ILogger<AuthenticatorStepUpOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Enter the newest code from your authenticator app.";

    public string Name => AuthenticatorOperations.StepUp;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorConfirmRequest>(request, out var input) || input?.Session is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        // A section that can't be used checks nothing, so nothing passes.
        if (authenticators.PolicyOrNull is not { Enabled: true } policy)
        {
            LogRefused(logger, account.SamAccountName, "authenticator apps are turned off or their settings can't be used");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Disabled, "Authenticator apps aren't turned on here.");
        }

        var stored = await authenticators.ReadAsync(account, cancellationToken);
        try
        {
            if (stored.Record is not { } record)
            {
                LogRefused(logger, account.SamAccountName, stored.Unreadable ? "the stored authenticator can't be used" : "no authenticator is set up");
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Unavailable,
                    "Your authenticator app can't be checked here. Open SHIP in its own window to do this.");
            }

            if (await authenticators.UserCanChangeItAsync(account, "a code from it wasn't accepted to confirm a change", cancellationToken))
            {
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Unavailable,
                    "Your authenticator app can't be checked here. Open SHIP in its own window to do this.");
            }

            if (!throttle.TryReserve(AuthenticatorUse.SignIn, account.Sid, policy, out _))
            {
                LogRefused(logger, account.SamAccountName, "codes are paused after too many wrong ones");
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode, InvalidCodeMessage);
            }

            var check = authenticators.CheckCode(account, record.Secret, input.Code);
            if (check == AuthenticatorCheck.Code)
            {
                throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
                LogAccepted(logger, account.SamAccountName);
                return BrokerResponse.Ok(request.Id, new AuthenticatorStepUpResult(timeProvider.GetUtcNow()));
            }

            if (throttle.RecordFailure(AuthenticatorUse.SignIn, account.Sid, policy))
            {
                LogPaused(logger, account.SamAccountName, policy.MaxWrongCodes, (int)Math.Ceiling(policy.LockoutDuration.TotalMinutes));
            }

            LogRefused(logger, account.SamAccountName, check == AuthenticatorCheck.Replayed ? "the code was already used" : "wrong code");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode, InvalidCodeMessage);
        }
        finally
        {
            stored.Wipe();
        }
    }

    [LoggerMessage(EventId = 1225, Level = LogLevel.Information, Message = "{Account} confirmed a change made inside a home portal's frame with a code from their authenticator app.")]
    private static partial void LogAccepted(ILogger logger, string account);

    [LoggerMessage(EventId = 1226, Level = LogLevel.Warning, Message = "A code to confirm a change made inside a home portal's frame was refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 1207, Level = LogLevel.Warning, Message = "Authenticator codes for {Account} are refused for {Minutes} minutes after {Count} wrong ones (confirming a change in a frame).")]
    private static partial void LogPaused(ILogger logger, string account, int count, int minutes);
}
