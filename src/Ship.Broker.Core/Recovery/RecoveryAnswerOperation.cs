using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Answer"/>: checks answers to the questions recovery asked, then continues like a verified
/// code (a reset token, or the emailed code still to enter). Wrong answers count against the account's own budget
/// (<see cref="QuestionsThrottle"/>); every refusal, including a paused account, gets the same answer after the same time.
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
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
        // Keyed the way questions are compared everywhere, so spacing differences from the stored question don't matter.
        var typed = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var answer in answers)
        {
            typed.TryAdd(SecurityQuestionsPolicy.QuestionText(answer.Question), answer.Answer);
        }

        var (reason, format, correct) = await CheckAsync(candidate, match, typed, input.PortalSessionId, cancellationToken);
        if (reason is not null)
        {
            LogAnswersRefused(logger, candidate?.Account.SamAccountName ?? login, reason);
            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidAnswers, InvalidAnswersMessage);
        }

        var account = candidate!.Account;
        var state = progress.Record(input.PortalSessionId, account.Sid, questions: true, usedPwmAnswers: format == ResponseFormat.Pwm, correctAnswers: correct);
        LogAnswersAccepted(logger, account.SamAccountName, match.Profile!.Name, format == ResponseFormat.Pwm ? "PWM" : "SHIP");
        return await flow.ContinueAsync(request, candidate, match.Profile, state, input.PortalSessionId, cancellationToken);
    }

    /// <summary>Null when the answers are right, otherwise why not (for the event log); and how many were right.</summary>
    private async Task<(string? Reason, ResponseFormat Format, int Correct)> CheckAsync(
        RecoveryAccount? candidate, RecoveryMatch match, Dictionary<string, string> typed, string portalSessionId, CancellationToken cancellationToken)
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
        if (reason is null && !throttle.TryReserve(candidate!.Account.Sid, policy.MaxWrongAnswers, policy.LockoutDuration))
        {
            reason = "answers are paused after too many wrong ones";
        }

        if (reason is not null)
        {
            // As much work as wrong answers for the costliest account would take, so a refusal can't be told from them.
            questions.SpendRestOfBudget(null);
            return (reason, ResponseFormat.Ship, 0);
        }

        var (questionsAsked, format) = asked!.Value;
        var correct = questions.CountCorrect(questionsAsked, typed);
        // At least one, whatever the policy says: zero would let any answers through.
        var needed = profile!.CorrectAnswersNeeded(questionsAsked.Count);
        var account = candidate!.Account;
        if (correct >= needed && questionsAsked.All(response => typed.ContainsKey(SecurityQuestionsPolicy.QuestionText(response.Question))))
        {
            throttle.Reset(account.Sid);
            return (null, format, correct);
        }

        // Topped up to the same work as every other failure, however cheap or costly this account's answers are to check.
        questions.SpendRestOfBudget(questionsAsked);
        if (throttle.RecordFailure(account.Sid, policy.MaxWrongAnswers, policy.LockoutDuration))
        {
            LogPaused(logger, account.SamAccountName, policy.MaxWrongAnswers, (int)Math.Ceiling(policy.LockoutDuration.TotalMinutes));
            if (!string.IsNullOrWhiteSpace(candidate.RecoveryEmail))
            {
                _ = recovery.SendLockoutNoticeInBackground(RecoveryMail.QuestionsLocked(candidate, policy.MaxWrongAnswers, policy.LockoutDuration), account.SamAccountName);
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
