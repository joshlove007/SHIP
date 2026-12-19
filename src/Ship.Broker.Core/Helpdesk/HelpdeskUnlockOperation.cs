using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.Unlock"/>: clears a lockout, as the helpdesk user. The user is told when
/// <see cref="NotificationsPolicy.AccountUnlocked"/> is on.
/// </summary>
public sealed class HelpdeskUnlockOperation(HelpdeskActions actions, IAdminDirectory directory, SecurityNotices notices) : IDirectoryWriteOperation
{
    public string Name => HelpdeskOperations.Unlock;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, [HelpdeskAction.Unlock], "unlock", screen: null,
                async (helpdesk, _, target, ct) =>
                {
                    var outcome = await directory.UnlockAsync(helpdesk.Account, target.User.Summary.Id, ct);
                    if (outcome == AdminChangeOutcome.Done)
                    {
                        notices.ByHelpdesk(SecurityEvent.AccountUnlocked, target.Sid, target.User.Summary.SamAccountName, helpdesk.Account);
                    }

                    return outcome;
                }, respond: null, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
