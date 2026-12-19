using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Start"/>: emails a code to the account's recovery address if, and only if, the account
/// may use recovery and its profile uses email codes. The answer and its timing are the same for every username.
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
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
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
        var questionsOffered = recovery.QuestionsOffered;
        var authenticatorOffered = recovery.AuthenticatorOffered;
        var message = !codeOffered && questionsOffered ? QuestionsOnlyMessage : !codeOffered && authenticatorOffered ? AuthenticatorOnlyMessage : StartMessage;
        return BrokerResponse.Ok(request.Id, new RecoveryStartResult(
            message, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime, codeOffered, questionsOffered, authenticatorOffered));
    }

    [LoggerMessage(EventId = 6002, Level = LogLevel.Warning, Message = "No recovery code sent for '{Login}': {Reason}.")]
    private static partial void LogCodeNotSent(ILogger logger, string login, string reason);
}
