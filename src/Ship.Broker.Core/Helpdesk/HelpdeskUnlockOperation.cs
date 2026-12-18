using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary><see cref="HelpdeskOperations.Unlock"/>: clears a lockout, as the helpdesk user.</summary>
public sealed class HelpdeskUnlockOperation(HelpdeskActions actions, IAdminDirectory directory) : IBrokerOperation
{
    public string Name => HelpdeskOperations.Unlock;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, [HelpdeskAction.Unlock], "unlock", screen: null,
                (helpdesk, _, target, ct) => directory.UnlockAsync(helpdesk.Account, target.User.Summary.Id, ct), respond: null, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
