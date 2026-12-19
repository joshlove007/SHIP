using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Answer"/>: checks answers to the questions recovery asked, then continues like a verified
/// code (a reset token, or the emailed code still to enter). Wrong answers count against the account's own budget
/// (<see cref="QuestionsThrottle"/>); every refusal, including a paused account, gets the same answer after the same time:
/// the floor, or how long checking the most expensive answers the policy allows would take, if that's longer. Refusals
/// that check nothing just wait; real checks share a few slots (<see cref="SecurityQuestions.TryCountCorrectAsync"/>).
/// </summary>
public sealed partial class RecoveryAnswerOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    RecoveryProgress progress,
    SecurityQuestions questions,
    QuestionsThrottle throttle,
    ILogger<RecoveryAnswerOperation> logger) : IBrokerOperation
{
    public const string InvalidAnswersMessage =
        "Those answers didn't work. Check them and try again; after several wrong tries, answers are refused for a while.";

    private const int MaxAnswers = 10;
    private const int MaxLength = 1000;

    public string Name => RecoveryOperations.Answer;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryAnswerRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            input.Answers is not { Count: > 0 and <= MaxAnswers } answers ||
            answers.Any(answer => answer?.Question is not { Length: <= MaxLength } || answer.Answer is not { Length: <= MaxLength }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var hold = questions.CheckBudgetTime;
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
        // Keyed the way questions are compared everywhere, so spacing differences from the stored question don't matter.
        var typed = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var answer in answers)
        {
            typed.TryAdd(SecurityQuestionsPolicy.QuestionText(answer.Question), answer.Answer);
        }

        var (reason, format, correct) = await CheckAsync(candidate, match, typed, input.PortalSessionId, started, hold, cancellationToken);
        if (reason is not null)
        {
            LogAnswersRefused(logger, candidate?.Account.SamAccountName ?? login, reason);
            await recovery.HoldUntilFloorAsync(started, hold, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidAnswers, InvalidAnswersMessage);
        }

        var account = candidate!.Account;
        var state = progress.Record(input.PortalSessionId, account.Sid, questions: true, usedPwmAnswers: format == ResponseFormat.Pwm, correctAnswers: correct);
        LogAnswersAccepted(logger, account.SamAccountName, match.Profile!.Name, format == ResponseFormat.Pwm ? "PWM" : "SHIP");
        return await flow.ContinueAsync(request, candidate, match.Profile, state, input.PortalSessionId, cancellationToken);
    }

    /// <summary>Null when the answers are right, otherwise why not (for the event log); and how many were right.</summary>
    private async Task<(string? Reason, ResponseFormat Format, int Correct)> CheckAsync(
        RecoveryAccount? candidate, RecoveryMatch match, Dictionary<string, string> typed, string portalSessionId, long started, TimeSpan hold, CancellationToken cancellationToken)
    {
        var policy = questions.Policy;
        string? reason = match.Refusal;
        var profile = match.Profile;
        if (reason is null && profile!.SecurityQuestions == RecoveryMethodUse.Off)
        {
            reason = $"its recovery profile '{profile.Name}' doesn't use security questions";
        }

        if (reason is null && profile!.EmailCode == RecoveryMethodUse.Required && !progress.Get(portalSessionId, candidate!.Account.Sid).Email)
        {
            reason = $"its recovery profile '{profile.Name}' asks for the emailed code first";
        }

        var asked = reason is null ? await flow.QuestionsAsync(candidate!, profile!, cancellationToken) : null;
        if (reason is null && asked is null)
        {
            reason = "not enough security answers set up";
        }

        // Reserved before checking, so parallel requests can't all slip under the limit.
        var reservation = 0L;
        if (reason is null && !throttle.TryReserve(candidate!.Account.Sid, policy.MaxWrongAnswers, policy.LockoutDuration, out reservation))
        {
            reason = "answers are paused after too many wrong ones";
        }

        if (reason is not null)
        {
            // Nothing is hashed: the answer waits as long as checking the costliest answers would take instead.
            return (reason, ResponseFormat.Ship, 0);
        }

        var (questionsAsked, format) = asked!.Value;
        var account = candidate!.Account;
        if (await questions.TryCountCorrectAsync(questionsAsked, typed, recovery.TimeLeft(started, hold), cancellationToken) is not { } correct)
        {
            // Too busy to check them in time: the same refusal, and the try isn't counted against the account.
            throttle.Release(account.Sid, reservation);
            return ("the broker was busy checking other answers", format, 0);
        }

        // At least one, whatever the policy says: zero would let any answers through.
        var needed = profile!.CorrectAnswersNeeded(questionsAsked.Count);
        if (correct >= needed && questionsAsked.All(response => typed.ContainsKey(SecurityQuestionsPolicy.QuestionText(response.Question))))
        {
            throttle.Reset(account.Sid);
            return (null, format, correct);
        }

        if (throttle.RecordFailure(account.Sid, policy.MaxWrongAnswers, policy.LockoutDuration))
        {
            LogPaused(logger, account.SamAccountName, policy.MaxWrongAnswers, (int)Math.Ceiling(policy.LockoutDuration.TotalMinutes));
            if (!string.IsNullOrWhiteSpace(candidate.RecoveryEmail))
            {
                _ = recovery.SendLockoutNoticeInBackground(
                    recovery.WithSecureLink(RecoveryMail.QuestionsLocked(candidate, policy.MaxWrongAnswers, policy.LockoutDuration), candidate.Account), account.SamAccountName);
            }
        }

        return ($"wrong answers ({correct} of {questionsAsked.Count} right, {needed} needed)", format, 0);
    }

    [LoggerMessage(EventId = 6101, Level = LogLevel.Information, Message = "Security answers accepted for {Account} (recovery profile '{Profile}', stored in {Format} format).")]
    private static partial void LogAnswersAccepted(ILogger logger, string account, string profile, string format);

    [LoggerMessage(EventId = 6102, Level = LogLevel.Warning, Message = "Security answers refused for '{Login}': {Reason}.")]
    private static partial void LogAnswersRefused(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 6103, Level = LogLevel.Warning, Message = "Security answers for {Account} are refused for {Minutes} minutes after {Count} wrong tries.")]
    private static partial void LogPaused(ILogger logger, string account, int count, int minutes);
}
