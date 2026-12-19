using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.CheckAnswers"/>: checks the answers the caller gave. Every question asked has to be answered
/// right. Wrong answers count against the account's own budget, shared with password recovery, and checks share the broker's
/// slots for hashing answers.
/// </summary>
public sealed class HelpdeskCheckAnswersOperation(HelpdeskCallers callers, SecurityQuestions questions, QuestionsThrottle throttle) : IBrokerOperation
{
    public string Name => HelpdeskOperations.CheckAnswers;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskAnswersRequest>(request, out var input) ||
            input.Answers is not { Count: > 0 and <= HelpdeskAnswersRequest.MaxAnswers } answers ||
            answers.Any(answer => answer?.Question is not { Length: <= HelpdeskAnswersRequest.MaxLength } ||
                                  answer.Answer is not { Length: <= HelpdeskAnswersRequest.MaxLength }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        const HelpdeskVerificationMethod method = HelpdeskVerificationMethod.SecurityQuestions;
        var (context, refusal) = await callers.EnterAsync(request, input.Session, input.Target, method, counts: true, cancellationToken);
        if (context is null)
        {
            return refusal!;
        }

        if (await callers.QuestionsAsync(context, cancellationToken) is not { } asked || questions.PolicyOrNull is not { } policy)
        {
            return callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable,
                "They don't have enough security answers set up, or security questions are off.", "not enough security answers set up");
        }

        // Keyed the way questions are compared everywhere, so spacing differences from the stored question don't matter.
        var typed = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var answer in answers)
        {
            typed.TryAdd(SecurityQuestionsPolicy.QuestionText(answer.Question), answer.Answer);
        }

        var sid = context.Target.Sid;
        if (!throttle.TryReserve(sid, policy.MaxWrongAnswers, policy.LockoutDuration, out var reservation))
        {
            return callers.Failed(request, context, method, BrokerErrorCodes.Throttled,
                "Answers for this account are paused after too many wrong ones. Try again later, or check them another way.", "answers are paused after too many wrong ones");
        }

        if (await questions.TryCountCorrectAsync(asked, typed, questions.CheckBudgetTime + TimeSpan.FromSeconds(5), cancellationToken) is not { } correct)
        {
            throttle.Release(sid, reservation);
            return callers.Failed(request, context, method, BrokerErrorCodes.Busy, "The broker is busy checking answers. Try again in a moment.", "the broker was busy checking other answers");
        }

        if (correct == asked.Count && asked.All(response => typed.ContainsKey(SecurityQuestionsPolicy.QuestionText(response.Question))))
        {
            throttle.Reset(sid);
            return await callers.PassedAsync(request, context, method, cancellationToken);
        }

        throttle.RecordFailure(sid, policy.MaxWrongAnswers, policy.LockoutDuration);
        return callers.Failed(request, context, method, HelpdeskErrorCodes.WrongAnswers,
            "Those answers didn't all match. Ask again, or check them another way.", $"wrong answers ({correct} of {asked.Count} right)");
    }
}
