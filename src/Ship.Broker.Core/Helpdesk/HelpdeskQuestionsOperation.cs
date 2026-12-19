using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.Questions"/>: the security questions to ask the caller, the same ones password recovery
/// would ask. Only the question texts are sent; the stored answers never leave the broker.
/// </summary>
public sealed class HelpdeskQuestionsOperation(HelpdeskCallers callers) : IBrokerOperation
{
    public string Name => HelpdeskOperations.Questions;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        const HelpdeskVerificationMethod method = HelpdeskVerificationMethod.SecurityQuestions;
        var (context, refusal) = await callers.EnterAsync(request, input.Session, input.Target, method, counts: false, cancellationToken);
        if (context is null)
        {
            return refusal!;
        }

        return await callers.QuestionsAsync(context, cancellationToken) is { } asked
            ? BrokerResponse.Ok(request.Id, new HelpdeskQuestions([.. asked.Select(response => response.Question)]))
            : callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable,
                "They don't have enough security answers set up, or security questions are off.", "not enough security answers set up");
    }
}
