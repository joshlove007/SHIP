using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.Unlock"/>. The user is told when <see cref="NotificationsPolicy.AccountUnlocked"/> is on.</summary>
public sealed class AdminUnlockOperation(AdminActions actions, IAdminDirectory directory, SecurityNotices notices) : IDirectoryWriteOperation
{
    public string Name => AdminOperations.Unlock;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "unlock", alwaysNeedsRecentSignIn: false, check: null,
                async (admin, user, ct) =>
                {
                    var outcome = await directory.UnlockAsync(admin.Account, user.Summary.Id, ct);
                    if (outcome == AdminChangeOutcome.Done)
                    {
                        notices.ByAdmin(SecurityEvent.AccountUnlocked, user.Summary.Sid, user.Summary.SamAccountName, admin.Account);
                    }

                    return outcome;
                }, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
