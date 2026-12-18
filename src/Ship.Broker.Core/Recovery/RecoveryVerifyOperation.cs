using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Verify"/>: checks the code and hands out a reset token bound to the portal session and
/// the account. Every failure gets the same answer after the same time.
/// </summary>
public sealed partial class RecoveryVerifyOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    IOptionsMonitor<RecoveryPolicy> policy,
    RecoveryThrottle throttle,
    OneTimeCodeService codes,
    ResetTokenService tokens,
    ILogger<RecoveryVerifyOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest email we sent, or ask for a new code.";

    public string Name => RecoveryOperations.Verify;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryVerifyRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            input.Code is null ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var reason = lookupFailure ?? RecoveryEligibility.Refusal(candidate, policy.CurrentValue);
        if (reason is not null && candidate is not null)
        {
            codes.Revoke(RecoveryCoordinator.CodePurpose, candidate.Account.Sid);
        }

        if (reason is null && !throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && codes.Verify(RecoveryCoordinator.CodePurpose, candidate!.Account.Sid, input.Code) != CodeCheckOutcome.Accepted)
        {
            reason = "wrong, expired or used-up code";
        }

        if (reason is not null)
        {
            LogCodeRefused(logger, candidate?.Account.SamAccountName ?? login, reason);
            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidCode, InvalidCodeMessage);
        }

        var account = candidate!.Account;
        var (token, expiresAt) = tokens.Issue(account, input.PortalSessionId);
        LogCodeVerified(logger, account.SamAccountName);
        return BrokerResponse.Ok(request.Id, new RecoveryVerifyResult(token, expiresAt, account.SamAccountName, account.DisplayName));
    }

    [LoggerMessage(EventId = 6004, Level = LogLevel.Information, Message = "Recovery code verified for {Account}.")]
    private static partial void LogCodeVerified(ILogger logger, string account);

    [LoggerMessage(EventId = 6005, Level = LogLevel.Warning, Message = "Recovery code refused for '{Login}': {Reason}.")]
    private static partial void LogCodeRefused(ILogger logger, string login, string reason);
}
