using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PushChannels;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Start"/>: emails a code to the account's recovery address if, and only if, the account
/// may use recovery and its profile uses email codes. With <see cref="RecoveryCodeVia.Push"/> it sends the code to the
/// account's confirmed push channel instead, if its profile uses push codes. The answer and its timing are the same for
/// every username, and never say whether (or which) channel an account has.
/// </summary>
public sealed partial class RecoveryStartOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    RecoveryThrottle throttle,
    OneTimeCodeService codes,
    ILogger<RecoveryStartOperation> logger) : IBrokerOperation
{
    public const string StartMessage =
        "If that account exists and has a recovery email on file, we've sent a code to it. It can take a minute to arrive; check your spam folder too.";

    public const string QuestionsOnlyMessage = "Answer your security questions to continue.";

    public const string AuthenticatorOnlyMessage = "Enter a code from your authenticator app to continue.";

    public const string PushMessage =
        "If that account exists and has a confirmed push channel, we've sent a code to it. It can take a minute to arrive.";

    public string Name => RecoveryOperations.Start;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryStartRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            !RecoveryCodeVia.IsValid(input.Via))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
        if (input.Via == RecoveryCodeVia.Push)
        {
            await SendPushCodeAsync(login, candidate, match, cancellationToken);
            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Ok(request.Id, Result(PushMessage));
        }

        var reason = match.Refusal;
        if (reason is null && match.Profile!.EmailCode == RecoveryMethodUse.Off)
        {
            reason = $"its recovery profile '{match.Profile.Name}' doesn't use email codes";
        }

        if (reason is null && !flow.CanUseEmail(candidate!, match.Profile!))
        {
            reason = "no recovery email on file";
        }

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
            _ = recovery.SendInBackground(RecoveryMail.Code(recovery.Mail, candidate!, code), candidate!.Account.SamAccountName, isCode: true);
        }

        await recovery.HoldUntilFloorAsync(started, cancellationToken);
        var codeOffered = recovery.CodeOffered;
        var message = !codeOffered && recovery.QuestionsOffered ? QuestionsOnlyMessage
            : !codeOffered && recovery.AuthenticatorOffered ? AuthenticatorOnlyMessage
            : StartMessage;
        return BrokerResponse.Ok(request.Id, Result(message));
    }

    // Describes the policy, never the account.
    private RecoveryStartResult Result(string message) => new(
        message, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime, recovery.CodeOffered, recovery.QuestionsOffered, recovery.AuthenticatorOffered,
        recovery.PushOffered);

    private async Task SendPushCodeAsync(string login, RecoveryAccount? candidate, RecoveryMatch match, CancellationToken cancellationToken)
    {
        var reason = match.Refusal;
        if (reason is null && match.Profile!.PushCode == RecoveryMethodUse.Off)
        {
            reason = $"its recovery profile '{match.Profile.Name}' doesn't use push codes";
        }

        PushDestination? destination = null;
        if (reason is null && (destination = await flow.PushDestinationAsync(candidate!, match.Profile!, cancellationToken)) is null)
        {
            reason = "no confirmed push channel it can use";
        }

        IssuedCode? code = null;
        if (reason is null && !throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && (code = codes.Issue(RecoveryCoordinator.PushCodePurpose, candidate!.Account.Sid, RecoveryCoordinator.PushBinding(destination!))) is null)
        {
            reason = "a code was sent less than a minute ago";
        }

        if (code is null)
        {
            LogPushCodeNotSent(logger, candidate?.Account.SamAccountName ?? login, reason!);
            return;
        }

        _ = recovery.SendPushInBackground(destination!, PushChannelText.RecoveryCode(candidate!.Account, code), candidate.Account.SamAccountName);
    }

    [LoggerMessage(EventId = 6411, Level = LogLevel.Warning, Message = "No recovery code sent to a push channel for '{Login}': {Reason}.")]
    private static partial void LogPushCodeNotSent(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 6002, Level = LogLevel.Warning, Message = "No recovery code sent for '{Login}': {Reason}.")]
    private static partial void LogCodeNotSent(ILogger logger, string login, string reason);
}
