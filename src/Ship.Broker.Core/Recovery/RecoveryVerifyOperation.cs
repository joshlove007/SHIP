using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Verify"/>: checks the code, then either hands out a reset token bound to the portal
/// session and the account, or (when the account's profile also wants security answers) the questions to answer. Every
/// failure gets the same answer after the same time.
/// </summary>
public sealed partial class RecoveryVerifyOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    RecoveryProgress progress,
    RecoveryThrottle throttle,
    OneTimeCodeService codes,
    ITicketKey ticketKey,
    ILogger<RecoveryVerifyOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest email we sent, or ask for a new code.";

    public const string InvalidPushCodeMessage = "That code didn't work. Check the latest message we sent, or ask for a new code.";

    public string Name => RecoveryOperations.Verify;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryVerifyRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            input.Code is null ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            !RecoveryCodeVia.IsValid(input.Via))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // A ticket key that can't be read (event 5233) fails the request here, before a code is used up, rather than when the
        // token it earns is signed.
        _ = ticketKey.Keys;

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
        var push = input.Via == RecoveryCodeVia.Push;
        var purpose = push ? RecoveryCoordinator.PushCodePurpose : RecoveryCoordinator.CodePurpose;
        var reason = match.Refusal ??
            (push
                ? match.Profile!.PushCode == RecoveryMethodUse.Off ? $"its recovery profile '{match.Profile.Name}' doesn't use push codes" : null
                : match.Profile!.EmailCode == RecoveryMethodUse.Off ? $"its recovery profile '{match.Profile.Name}' doesn't use email codes" : null);
        // A push code only counts while the destination it went to is still the account's, usable and on the same server.
        PushChannels.PushDestination? destination = null;
        if (push && reason is null && (destination = await flow.PushDestinationAsync(candidate!, match.Profile!, cancellationToken)) is null)
        {
            reason = "no usable push channel any more";
        }

        if (reason is not null && candidate is not null)
        {
            codes.Revoke(purpose, candidate.Account.Sid);
        }

        if (reason is null && !throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && codes.Verify(purpose, candidate!.Account.Sid, input.Code, destination is null ? null : RecoveryCoordinator.PushBinding(destination)) != CodeCheckOutcome.Accepted)
        {
            reason = "wrong, expired or used-up code";
        }

        if (reason is not null)
        {
            if (push)
            {
                LogPushCodeRefused(logger, candidate?.Account.SamAccountName ?? login, reason);
            }
            else
            {
                LogCodeRefused(logger, candidate?.Account.SamAccountName ?? login, reason);
            }

            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidCode, push ? InvalidPushCodeMessage : InvalidCodeMessage);
        }

        var account = candidate!.Account;
        var state = progress.Record(input.PortalSessionId, account.Sid, email: !push, push: push);
        if (push)
        {
            LogPushCodeVerified(logger, account.SamAccountName, match.Profile!.Name);
        }
        else
        {
            LogCodeVerified(logger, account.SamAccountName, match.Profile!.Name);
        }
        return await flow.ContinueAsync(request, candidate, match.Profile, state, input.PortalSessionId, cancellationToken);
    }

    [LoggerMessage(EventId = 6004, Level = LogLevel.Information, Message = "Recovery code verified for {Account} (recovery profile '{Profile}').")]
    private static partial void LogCodeVerified(ILogger logger, string account, string profile);

    [LoggerMessage(EventId = 6005, Level = LogLevel.Warning, Message = "Recovery code refused for '{Login}': {Reason}.")]
    private static partial void LogCodeRefused(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 6413, Level = LogLevel.Information, Message = "Recovery code from a push channel verified for {Account} (recovery profile '{Profile}').")]
    private static partial void LogPushCodeVerified(ILogger logger, string account, string profile);

    [LoggerMessage(EventId = 6414, Level = LogLevel.Warning, Message = "Recovery code from a push channel refused for '{Login}': {Reason}.")]
    private static partial void LogPushCodeRefused(ILogger logger, string login, string reason);
}
