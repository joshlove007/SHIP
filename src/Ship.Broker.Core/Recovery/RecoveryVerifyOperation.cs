using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Verify"/>: checks the code and hands out a reset token bound to the portal session and
/// the account. Every failure gets the same answer after the same time.
/// </summary>
public sealed class RecoveryVerifyOperation(RecoveryCoordinator recovery, OneTimeCodeService codes, ResetTokenService tokens) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest email we sent, or ask for a new code.";

    public string Name => RecoveryOperations.Verify;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryVerifyRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            input.Code is null ||
            !RecoveryCoordinator.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var candidate = await recovery.Directory.FindRecoveryAccountAsync(login, cancellationToken);
        var reason = RecoveryEligibility.Refusal(candidate, recovery.Policy);
        if (reason is not null && candidate is not null)
        {
            codes.Revoke(RecoveryCoordinator.CodePurpose, candidate.Account.Sid);
        }

        if (reason is null && !recovery.Throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && codes.Verify(RecoveryCoordinator.CodePurpose, candidate!.Account.Sid, input.Code) != CodeCheck.Accepted)
        {
            reason = "wrong, expired or used-up code";
        }

        if (reason is not null)
        {
            RecoveryCoordinator.LogCodeRefused(recovery.Logger, candidate?.Account.SamAccountName ?? login, reason);
            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidCode, InvalidCodeMessage);
        }

        var account = candidate!.Account;
        var (token, expiresAt) = tokens.Issue(account, input.PortalSessionId);
        RecoveryCoordinator.LogCodeVerified(recovery.Logger, account.SamAccountName);
        return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(token, expiresAt, account.SamAccountName, account.DisplayName));
    }
}
