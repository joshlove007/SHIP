using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// <see cref="QuestionsOperations.Save"/>: replaces the signed-in user's security answers with a new set, hashed in SHIP's
/// format. Needs a recent sign-in, so a session left open on a shared computer can't be used to plant answers.
/// </summary>
public sealed partial class QuestionsSaveOperation(
    SessionResolver sessions, SecurityQuestions questions, QuestionsThrottle throttle, TimeProvider timeProvider, SecurityNotices notices, ILogger<QuestionsSaveOperation> logger) : IDirectoryWriteOperation
{
    private const int MaxInputLength = 1000;

    public string Name => QuestionsOperations.Save;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SecurityQuestionsSaveRequest>(request, out var input) ||
            input.Answers is not { Count: > 0 and <= 20 } answers ||
            answers.Any(answer => answer?.Question is not { Length: <= MaxInputLength } || answer.Answer is not { Length: <= MaxInputLength }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        var policy = questions.Policy;
        if (!policy.Enabled)
        {
            LogRefused(logger, account.SamAccountName, "security questions are turned off in the broker policy");
            return BrokerResponse.Fail(request.Id, QuestionsErrorCodes.Disabled, "Security questions aren't turned on here.");
        }

        if (!session.Ticket.IsRecentSignIn(ConfirmGroup.AccountSecurity, policy.SaveMaxSignInAge, timeProvider.GetUtcNow()))
        {
            LogRefused(logger, account.SamAccountName, "the sign-in is older than the policy allows for this");
            return BrokerResponse.Fail(request.Id, QuestionsErrorCodes.ReauthenticationRequired, "For your security, sign in again before changing your security questions.");
        }

        if (Check(answers, policy) is { } problem)
        {
            LogRefused(logger, account.SamAccountName, "the answers break a rule");
            return BrokerResponse.Fail(request.Id, QuestionsErrorCodes.InvalidAnswers, problem.Message);
        }

        var value = questions.Hash(Accepted(answers, policy), timeProvider.GetUtcNow());
        var store = questions.Store;
        var outcome = await store.WriteAsync(account, value, account, cancellationToken);
        if (outcome != ResponseWriteOutcome.Written)
        {
            LogRefused(logger, account.SamAccountName, outcome == ResponseWriteOutcome.Denied ? "the directory doesn't let the account or the broker write them" : "the store refused them");
            return BrokerResponse.Fail(request.Id, QuestionsErrorCodes.NotSaved, "Your security questions couldn't be saved. Ask your administrator to check the broker's event log.");
        }

        throttle.Reset(account.Sid);
        LogSaved(logger, account.SamAccountName, answers.Count, store.Storage);
        notices.ByOwner(SecurityEvent.SecurityQuestionsSaved, account, request);
        return BrokerResponse.Ok(request.Id, await QuestionsMineOperation.StatusAsync(questions, session, timeProvider, cancellationToken));
    }

    /// <summary>The first rule the answers break, with a message for the user, or null.</summary>
    internal static (string Message, int Index)? Check(IReadOnlyList<SecurityAnswer> answers, SecurityQuestionsPolicy policy)
    {
        if (answers.Count != policy.QuestionsToSet)
        {
            return ($"Answer {policy.QuestionsToSet} questions.", -1);
        }

        var pool = policy.Pool;
        var questionsSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var answersSeen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < answers.Count; i++)
        {
            var question = SecurityQuestionsPolicy.QuestionText(answers[i].Question);
            var fromPool = pool.Any(known => string.Equals(known, question, StringComparison.OrdinalIgnoreCase));
            if (!fromPool && !policy.AllowCustomQuestions)
            {
                return ("Pick each question from the list.", i);
            }

            if (question.Length is < 5 or > SecurityQuestionsPolicy.MaxQuestionLength)
            {
                return ($"Questions must be 5 to {SecurityQuestionsPolicy.MaxQuestionLength} characters long.", i);
            }

            if (!questionsSeen.Add(question))
            {
                return ("Choose a different question for each answer.", i);
            }

            var answer = AnswerText.Normalize(answers[i].Answer, caseInsensitive: true);
            if (answer.Length < policy.MinimumAnswerLength || answer.Length > policy.MaximumAnswerLength)
            {
                return ($"Answers must be {policy.MinimumAnswerLength} to {policy.MaximumAnswerLength} characters long.", i);
            }

            if (answer == AnswerText.Normalize(question, caseInsensitive: true))
            {
                return ("An answer can't be the question itself.", i);
            }

            if (!answersSeen.Add(answer))
            {
                return ("Give a different answer to each question.", i);
            }
        }

        return null;
    }

    private static List<(string Question, bool AdminDefined, string Answer)> Accepted(IReadOnlyList<SecurityAnswer> answers, SecurityQuestionsPolicy policy)
    {
        var pool = policy.Pool;
        return [.. answers.Select(answer =>
        {
            var question = SecurityQuestionsPolicy.QuestionText(answer.Question);
            var known = pool.FirstOrDefault(text => string.Equals(text, question, StringComparison.OrdinalIgnoreCase));
            return (known ?? question, known is not null, answer.Answer);
        })];
    }

    [LoggerMessage(EventId = 6104, Level = LogLevel.Information, Message = "{Account} saved their security questions ({Count} answers, stored in {Storage}).")]
    private static partial void LogSaved(ILogger logger, string account, int count, ResponseStorage storage);

    [LoggerMessage(EventId = 6105, Level = LogLevel.Warning, Message = "Saving security questions refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);
}
