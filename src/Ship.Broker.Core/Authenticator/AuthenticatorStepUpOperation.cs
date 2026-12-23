using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.StepUp"/>: checks that the person at a home portal's frame is the one signed in, before a
/// sensitive change made there. Someone with an authenticator app gives a current code from it (a recovery code is for
/// getting in, not for this; each code works once, and wrong ones count towards the sign-in pause). Someone without one may
/// give their current password instead, through the same gate as signing in. Nothing is stored.
/// </summary>
public sealed partial class AuthenticatorStepUpOperation(
    SessionResolver sessions,
    Authenticators authenticators,
    AuthenticatorThrottle throttle,
    CredentialGate credentials,
    IAccountDirectory directory,
    TimeProvider timeProvider,
    ILogger<AuthenticatorStepUpOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Enter the newest code from your authenticator app.";
    private const string CantCheckMessage = "This can't be confirmed here. Open SHIP in its own window to do this.";

    public string Name => AuthenticatorOperations.StepUp;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorStepUpRequest>(request, out var input) || input?.Session is null ||
            (input.Code is null) == (input.Password is null) || (input.Password is { } typed && !BrokerRequests.IsValidPassword(typed)))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        return input.Password is { } password
            ? await CheckPasswordAsync(request, session.Account, password, cancellationToken)
            : await CheckCodeAsync(request, session.Account, input.Code!, cancellationToken);
    }

    private async Task<BrokerResponse> CheckCodeAsync(BrokerRequest request, DirectoryAccount account, string code, CancellationToken cancellationToken)
    {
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
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Unavailable, CantCheckMessage);
            }

            if (await authenticators.UserCanChangeItAsync(account, "a code from it wasn't accepted to confirm a change", cancellationToken))
            {
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Unavailable, CantCheckMessage);
            }

            if (!throttle.TryReserve(AuthenticatorUse.SignIn, account.Sid, policy, out _))
            {
                LogRefused(logger, account.SamAccountName, "codes are paused after too many wrong ones");
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode, InvalidCodeMessage);
            }

            var check = authenticators.CheckCode(account, record.Secret, code);
            if (check == AuthenticatorCheck.Code)
            {
                throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
                LogAccepted(logger, account.SamAccountName, "a code from their authenticator app");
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

    // Only for someone who has no authenticator app: whoever has one gives a code from it.
    private async Task<BrokerResponse> CheckPasswordAsync(BrokerRequest request, DirectoryAccount account, string password, CancellationToken cancellationToken)
    {
        // Not knowing whether there's an authenticator to ask for is never "there isn't".
        if (authenticators.PolicyOrNull is not { } policy)
        {
            LogRefused(logger, account.SamAccountName, "the authenticator settings can't be used, so a password isn't enough");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Unavailable, CantCheckMessage);
        }

        if (policy.Enabled && (await authenticators.ReadWithoutSecretAsync(account, cancellationToken)).IsSet)
        {
            LogRefused(logger, account.SamAccountName, "a password was given but the account has an authenticator app");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode, "Enter the code from your authenticator app instead.");
        }

        var entry = await credentials.EnterAsync(account.SamAccountName, cancellationToken);
        if (entry.Account is not { } checkedAccount || !string.Equals(checkedAccount.Sid, account.Sid, StringComparison.OrdinalIgnoreCase))
        {
            LogRefused(logger, account.SamAccountName, entry.RefusalReason ?? "the signed-in account isn't the one found by its name");
            return await credentials.FailAsync(request, entry, cancellationToken);
        }

        if (await directory.CheckPasswordAsync(checkedAccount, password, cancellationToken) == PasswordCheckOutcome.Invalid)
        {
            LogRefused(logger, account.SamAccountName, "wrong password");
            return await credentials.FailAsync(request, entry, cancellationToken);
        }

        credentials.Succeeded(checkedAccount);
        LogAccepted(logger, account.SamAccountName, "their password");
        return BrokerResponse.Ok(request.Id, new AuthenticatorStepUpResult(timeProvider.GetUtcNow()));
    }

    [LoggerMessage(EventId = 1225, Level = LogLevel.Information, Message = "{Account} confirmed a change made inside a home portal's frame with {Proof}.")]
    private static partial void LogAccepted(ILogger logger, string account, string proof);

    [LoggerMessage(EventId = 1226, Level = LogLevel.Warning, Message = "Confirming a change made inside a home portal's frame was refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 1207, Level = LogLevel.Warning, Message = "Authenticator codes for {Account} are refused for {Minutes} minutes after {Count} wrong ones (confirming a change in a frame).")]
    private static partial void LogPaused(ILogger logger, string account, int count, int minutes);
}
