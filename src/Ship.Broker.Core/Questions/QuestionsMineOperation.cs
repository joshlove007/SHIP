using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Questions;

/// <summary><see cref="QuestionsOperations.Mine"/>: the policy's rules and the signed-in user's own questions (never the answers).</summary>
public sealed class QuestionsMineOperation(SessionResolver sessions, SecurityQuestions questions, TimeProvider timeProvider) : IBrokerOperation
{
    public string Name => QuestionsOperations.Mine;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await sessions.ResolveSessionAsync(input, cancellationToken) is { } session
            ? BrokerResponse.Ok(request.Id, await StatusAsync(questions, session, timeProvider, cancellationToken))
            : SessionResolver.InvalidSession(request);
    }

    internal static async Task<SecurityQuestionsStatus> StatusAsync(SecurityQuestions questions, ResolvedSession session, TimeProvider timeProvider, CancellationToken cancellationToken)
    {
        var policy = questions.Policy;
        if (!policy.Enabled)
        {
            return new SecurityQuestionsStatus(false, false, [], false, null, false, null, null);
        }

        var (set, _) = await questions.ReadAsync(session.Account, cancellationToken);
        var usable = set is null ? [] : questions.Usable(set);
        var isSet = usable.Count >= policy.QuestionsToSet;
        var rules = new SecurityQuestionsRules(
            policy.Pool, policy.AllowCustomQuestions, policy.QuestionsToSet, policy.MinimumAnswerLength, policy.MaximumAnswerLength, SecurityQuestionsPolicy.MaxQuestionLength);
        var recentUntil = session.Ticket.RecentSignInUntil(ConfirmGroup.AccountSecurity, policy.SaveMaxSignInAge);
        return new SecurityQuestionsStatus(
            true,
            isSet,
            [.. usable.Select(response => response.Question)],
            set?.Format == ResponseFormat.Pwm,
            set?.SetAt,
            policy.PromptAfterSignIn && !isSet,
            rules,
            recentUntil > timeProvider.GetUtcNow() ? recentUntil : null);
    }
}
