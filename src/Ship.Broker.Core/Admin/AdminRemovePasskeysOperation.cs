using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Passkeys;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.RemovePasskeys"/>: removes all of a user's passkeys, for example after a lost or stolen device.
/// Always needs a recent sign-in. It works with passkeys turned off too, so nothing is left to come back.
/// </summary>
public sealed class AdminRemovePasskeysOperation(
    AdminActions actions, Passkeys.Passkeys passkeys, IEnumerable<IPasskeyAdminScope> scopes, SecurityNotices notices) : IDirectoryWriteOperation
{
    public string Name => AdminOperations.RemovePasskeys;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "remove passkeys", alwaysNeedsRecentSignIn: true, check: null, RemoveAsync, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> RemoveAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var target = AdminActions.ToAccount(user);
        if (!scopes.All(scope => scope.MayRemove(admin.Account, target)))
        {
            return AdminChangeOutcome.AccessDenied;
        }

        if (!await passkeys.RemoveAllAsync(user.Summary.Id, user.Summary.SamAccountName, cancellationToken))
        {
            return AdminChangeOutcome.Failed;
        }

        notices.ByAdmin(SecurityEvent.PasskeyRemoved, user.Summary.Sid, user.Summary.SamAccountName, admin.Account);
        return AdminChangeOutcome.Done;
    }
}
