using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Passkeys;

/// <summary>
/// <see cref="AdminOperations.RemovePasskeys"/>: removes every passkey of a user, for example after a lost phone or security
/// key. They add new ones in My profile. Works with passkeys turned off too, so nothing is left to come back. Always needs a recent sign-in, with the admin console's usual rules for protected
/// accounts and their own. The owner is told when <see cref="NotificationsPolicy.AuthenticatorChanged"/> is on.
/// </summary>
public sealed partial class AdminRemovePasskeysOperation(
    AdminActions actions, Passkeys passkeys, IEnumerable<IPasskeyAdminScope> scopes, SecurityNotices notices, ILogger<AdminRemovePasskeysOperation> logger)
    : IDirectoryWriteOperation
{
    public string Name => AdminOperations.RemovePasskeys;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "remove passkeys", alwaysNeedsRecentSignIn: true, check: null, RemoveAsync, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> RemoveAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var summary = user.Summary;
        // Passkeys are in SHIP's files, so the directory never sees this: where the host limits the console, so does this.
        var target = AdminActions.ToAccount(user);
        if (!scopes.All(scope => scope.MayRemove(admin.Account, target)))
        {
            return AdminChangeOutcome.AccessDenied;
        }

        if (await passkeys.RemoveAllAsync(summary.Id, summary.SamAccountName, cancellationToken) is not { } removed)
        {
            return AdminChangeOutcome.Failed;
        }

        if (removed != 0)
        {
            LogRemoved(logger, admin.Account.SamAccountName, summary.SamAccountName, removed);
            notices.ByAdmin(SecurityEvent.PasskeysReset, summary.Sid, summary.SamAccountName, admin.Account);
        }

        return AdminChangeOutcome.Done;
    }

    [LoggerMessage(EventId = 7804, Level = LogLevel.Information, Message = "Admin {Admin} removed the passkeys of {Account} ({Count}; -1 for a file that couldn't be read).")]
    private static partial void LogRemoved(ILogger logger, string admin, string account, int count);
}

/// <summary>
/// <see cref="HelpdeskOperations.RemovePasskeys"/>: removes every passkey of a user. Allowed, and the caller checked, as for
/// resetting an authenticator app. Passkeys are always in SHIP's own files, so the helpdesk user's AD rights on the user
/// decide where it reaches (<see cref="HelpdeskFileSecrets"/>). The owner is told when
/// <see cref="NotificationsPolicy.AuthenticatorChanged"/> is on.
/// </summary>
public sealed partial class HelpdeskRemovePasskeysOperation(
    HelpdeskActions actions, Passkeys passkeys, HelpdeskFileSecrets files, SecurityNotices notices, ILogger<HelpdeskRemovePasskeysOperation> logger) : IDirectoryWriteOperation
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
        var summary = target.User.Summary;
        if (await passkeys.RemoveAllAsync(summary.Id, summary.SamAccountName, cancellationToken) is not { } removed)
        {
            return AdminChangeOutcome.Failed;
        }

        if (removed != 0)
        {
            LogRemoved(logger, helpdesk.Account.SamAccountName, summary.SamAccountName, removed);
            notices.ByHelpdesk(SecurityEvent.PasskeysReset, target.Sid, summary.SamAccountName, helpdesk.Account);
        }

        return AdminChangeOutcome.Done;
    }

    [LoggerMessage(EventId = 7805, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk} removed the passkeys of {Account} ({Count}; -1 for a file that couldn't be read).")]
    private static partial void LogRemoved(ILogger logger, string helpdesk, string account, int count);
}
