using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.ResetAuthenticator"/>: removes a user's authenticator app and recovery codes, for example after a
/// lost phone. They set up a new one in My profile, or while signing in when the policy requires one. Always needs a recent
/// sign-in. In the directory it runs with the admin's own rights.
/// </summary>
public sealed partial class AdminResetAuthenticatorOperation(
    AdminActions actions, Authenticators authenticators, AuthenticatorThrottle throttle, SecurityNotices notices, ILogger<AdminResetAuthenticatorOperation> logger) : IDirectoryWriteOperation
{
    public string Name => AdminOperations.ResetAuthenticator;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "reset authenticator app", alwaysNeedsRecentSignIn: true,
                (_, _) => authenticators.Policy.Enabled ? null : (AuthenticatorErrorCodes.Disabled, "Authenticator apps aren't turned on here.", "authenticator apps are turned off"),
                ResetAsync, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> ResetAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var outcome = await authenticators.ClearAsync(AdminActions.ToAccount(user), admin.Account, cancellationToken);
        if (outcome == AuthenticatorWriteOutcome.Written)
        {
            throttle.Reset(AuthenticatorUse.SignIn, user.Summary.Sid);
            throttle.Reset(AuthenticatorUse.Recovery, user.Summary.Sid);
            notices.ByAdmin(SecurityEvent.AuthenticatorReset, user.Summary.Sid, user.Summary.SamAccountName, admin.Account);
            return AdminChangeOutcome.Done;
        }

        if (outcome == AuthenticatorWriteOutcome.Failed)
        {
            LogStoreRefused(logger, admin.Account.SamAccountName, user.Summary.SamAccountName);
        }

        return outcome == AuthenticatorWriteOutcome.Denied ? AdminChangeOutcome.AccessDenied : AdminChangeOutcome.Failed;
    }

    [LoggerMessage(EventId = 1216, Level = LogLevel.Warning, Message = "Admin {Admin} couldn't reset the authenticator app of {Account}: the store refused the change.")]
    private static partial void LogStoreRefused(ILogger logger, string admin, string account);
}
