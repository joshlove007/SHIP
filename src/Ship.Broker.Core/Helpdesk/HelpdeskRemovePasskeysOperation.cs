using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.RemovePasskeys"/>: removes all of a user's passkeys, for example after a lost device. They're
/// in SHIP's own files, so only where the helpdesk user's rights in the directory reach (<see cref="HelpdeskFileSecrets"/>).
/// The caller is checked as for an authenticator reset.
/// </summary>
public sealed class HelpdeskRemovePasskeysOperation(HelpdeskActions actions, Passkeys.Passkeys passkeys, HelpdeskFileSecrets files, SecurityNotices notices)
    : IDirectoryWriteOperation
{
    public string Name => HelpdeskOperations.RemovePasskeys;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, [HelpdeskAction.RemovePasskeys], "remove passkeys",
                (helpdesk, _, target, ct) => files.CheckAsync(helpdesk, target, inBrokerFiles: true, "passkeys", ct),
                RemoveAsync, respond: null, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> RemoveAsync(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken)
    {
        if (!await passkeys.RemoveAllAsync(target.User.Summary.Id, target.User.Summary.SamAccountName, cancellationToken))
        {
            return AdminChangeOutcome.Failed;
        }

        notices.ByHelpdesk(SecurityEvent.PasskeyRemoved, target.Sid, target.User.Summary.SamAccountName, helpdesk.Account);
        return AdminChangeOutcome.Done;
    }
}
