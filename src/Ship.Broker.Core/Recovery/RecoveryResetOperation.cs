using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Reset"/>: with a valid reset token, checks the account is still eligible and sets the
/// new password using the broker's own rights. The token works once; it survives only a password the domain rejected.
/// </summary>
public sealed class RecoveryResetOperation(RecoveryCoordinator recovery, ResetTokenService tokens) : IBrokerOperation
{
    public const string InvalidTokenMessage = "This reset has expired or was already used. Start again to get a new code.";

    public string Name => RecoveryOperations.Reset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryResetRequest>(request, out var input) ||
            !RecoveryCoordinator.IsValidPortalSession(input.PortalSessionId) ||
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
            RecoveryCoordinator.LogResetRefused(recovery.Logger, "(unknown)", "the reset token is invalid, expired, already used or from another session");
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidToken, InvalidTokenMessage);
        }

        var spent = false;
        try
        {
            var candidate = await recovery.Directory.FindRecoveryAccountBySidAsync(grant.Sid, cancellationToken);
            var name = candidate?.Account.SamAccountName ?? grant.Sid;
            if (RecoveryEligibility.Refusal(candidate, recovery.Policy) is { } reason)
            {
                tokens.Spend(grant);
                spent = true;
                RecoveryCoordinator.LogResetRefused(recovery.Logger, name, reason);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account can't reset its password here. Contact your administrator.");
            }

            var account = candidate!.Account;
            if (!recovery.Throttle.TryReserveAttempt(account.Sid))
            {
                RecoveryCoordinator.LogResetRefused(recovery.Logger, name, "throttled after repeated attempts");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many attempts. Wait a few minutes and try again.");
            }

            if (await recovery.Directory.ResetPasswordAsync(account, input.NewPassword, cancellationToken) == PasswordResetOutcome.Rejected)
            {
                RecoveryCoordinator.LogResetRefused(recovery.Logger, name, "the new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, or match one of your recent passwords.");
            }

            tokens.Spend(grant);
            spent = true;
            recovery.Throttle.Reset(account.Sid);
            var unlocked = false;
            if (recovery.Policy.UnlockOnReset)
            {
                try
                {
                    await recovery.Directory.UnlockAsync(account, cancellationToken);
                    unlocked = true;
                }
#pragma warning disable CA1031 // The password is already reset; the user should hear that, and the admin gets the unlock failure.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    RecoveryCoordinator.LogUnlockFailed(recovery.Logger, name, ex);
                }
            }

            RecoveryCoordinator.LogPasswordReset(recovery.Logger, name, unlocked ? " (any lockout cleared)" : string.Empty);
            if (recovery.Policy.NotifyOnReset)
            {
                _ = recovery.SendInBackground(recovery.ResetNoticeMail(candidate), name, isCode: false);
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
}
