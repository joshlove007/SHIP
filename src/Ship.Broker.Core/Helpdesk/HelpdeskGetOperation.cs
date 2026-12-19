using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary><see cref="HelpdeskOperations.Get"/>: the user card, read as the helpdesk user. Each opening is recorded.</summary>
public sealed partial class HelpdeskGetOperation(HelpdeskGate gate, HelpdeskTargets targets, HelpdeskCards cards, ILogger<HelpdeskGetOperation> logger) : IBrokerOperation
{
    public string Name => HelpdeskOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input) || HelpdeskActions.ParseTarget(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (helpdesk, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (helpdesk is null)
        {
            return refusal!;
        }

        var policy = gate.Policy;
        if (await targets.ReadAsync(helpdesk.Account, policy, target, cancellationToken) is not { } user)
        {
            return HelpdeskActions.NotFound(request);
        }

        LogOpened(logger, helpdesk.Account.SamAccountName, user.Label);
        return BrokerResponse.Ok(request.Id, await cards.BuildAsync(helpdesk.Account, policy, user, cancellationToken));
    }

    [LoggerMessage(EventId = 7572, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk} opened {Target}.")]
    private static partial void LogOpened(ILogger logger, string helpdesk, string target);
}
