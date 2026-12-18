using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Start"/>: emails a code to the account's recovery address if, and only if, the account
/// may use recovery. The answer and its timing are the same for every username.
/// </summary>
public sealed partial class RecoveryStartOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    IOptionsMonitor<RecoveryPolicy> policy,
    RecoveryThrottle throttle,
    OneTimeCodeService codes,
    ILogger<RecoveryStartOperation> logger) : IBrokerOperation
{
    public const string StartMessage =
        "If that account exists and has a recovery email on file, we've sent a code to it. It can take a minute to arrive; check your spam folder too.";

    public string Name => RecoveryOperations.Start;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryStartRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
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
        IssuedCode? code = null;
        if (reason is null && !throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && (code = codes.Issue(RecoveryCoordinator.CodePurpose, candidate!.Account.Sid)) is null)
        {
            reason = "a code was sent less than a minute ago";
        }

        if (code is null)
        {
            LogCodeNotSent(logger, candidate?.Account.SamAccountName ?? login, reason!);
        }
        else
        {
            _ = recovery.SendInBackground(RecoveryMail.Code(candidate!, code), candidate!.Account.SamAccountName, isCode: true);
        }

        await recovery.HoldUntilFloorAsync(started, cancellationToken);
        return BrokerResponse.Ok(request.Id, new RecoveryStartResult(StartMessage, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }

    [LoggerMessage(EventId = 6002, Level = LogLevel.Warning, Message = "No recovery code sent for '{Login}': {Reason}.")]
    private static partial void LogCodeNotSent(ILogger logger, string login, string reason);
}
