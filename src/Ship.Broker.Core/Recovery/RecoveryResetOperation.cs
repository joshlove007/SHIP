using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Reset"/>: with a valid reset token, checks the account is still eligible and sets the
/// new password using the broker's own rights. The token works once; it survives only a password the domain rejected.
/// </summary>
public sealed partial class RecoveryResetOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    IOptionsMonitor<RecoveryPolicy> policy,
    RecoveryThrottle throttle,
    ResetTokenService tokens,
    ILogger<RecoveryResetOperation> logger) : IBrokerOperation
{
    public const string InvalidTokenMessage = "This reset has expired or was already used. Start again to get a new code.";

    public string Name => RecoveryOperations.Reset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryResetRequest>(request, out var input) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        if (tokens.Claim(input.ResetToken, input.PortalSessionId) is not { } grant)
        {
            LogResetRefused(logger, "(unknown)", "the reset token is invalid, expired, already used or from another session");
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, InvalidTokenMessage);
        }

        var spent = false;
        try
        {
            var candidate = await directory.FindRecoveryAccountBySidAsync(grant.Sid, cancellationToken);
            var name = candidate?.Account.SamAccountName ?? grant.Sid;
            if (RecoveryEligibility.Refusal(candidate, policy.CurrentValue) is { } reason)
            {
                tokens.Spend(grant);
                spent = true;
                LogResetRefused(logger, name, reason);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account can't reset its password here. Contact your administrator.");
            }

            var account = candidate!.Account;
            if (!throttle.TryReserveAttempt(account.Sid))
            {
                LogResetRefused(logger, name, "throttled after repeated attempts");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many attempts. Wait a few minutes and try again.");
            }

            PasswordResetOutcome outcome;
            try
            {
                outcome = await directory.ResetPasswordAsync(account, input.NewPassword, cancellationToken);
            }
            catch
            {
                // The change may have been applied even though the answer never arrived, so the token can't be trusted to
                // still be unused. Only an explicit rejection by the domain's rules leaves it for another try.
                tokens.Spend(grant);
                spent = true;
                throw;
            }

            if (outcome == PasswordResetOutcome.Rejected)
            {
                LogResetRefused(logger, name, "the new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, or match one of your recent passwords.");
            }

            tokens.Spend(grant);
            spent = true;
            throttle.Reset(account.Sid);
            var unlocked = false;
            if (policy.CurrentValue.UnlockOnReset)
            {
                try
                {
                    await directory.UnlockAsync(account, cancellationToken);
                    unlocked = true;
                }
#pragma warning disable CA1031 // The password is already reset; the user should hear that, and the admin gets the unlock failure.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    LogUnlockFailed(logger, ex, name);
                }
            }

            LogPasswordReset(logger, name, unlocked ? " (any lockout cleared)" : string.Empty);
            if (policy.CurrentValue.NotifyOnReset)
            {
                _ = recovery.SendInBackground(RecoveryMail.ResetNotice(candidate, recovery.UtcNow()), name, isCode: false);
            }

            return BrokerResponse.Ok(request.Id, new RecoveryResetResult(account.SamAccountName));
        }
        finally
        {
            if (!spent)
            {
                tokens.Release(grant);
            }
        }
    }

    [LoggerMessage(EventId = 6006, Level = LogLevel.Information, Message = "Password of {Account} reset through recovery{Unlocked}.")]
    private static partial void LogPasswordReset(ILogger logger, string account, string unlocked);

    [LoggerMessage(EventId = 6007, Level = LogLevel.Warning, Message = "Password reset through recovery refused for {Account}: {Reason}.")]
    private static partial void LogResetRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 6010, Level = LogLevel.Error, Message = "The password of {Account} was reset, but unlocking the account failed.")]
    private static partial void LogUnlockFailed(ILogger logger, Exception exception, string account);
}