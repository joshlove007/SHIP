using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.ResetAuthenticator"/>: removes a user's authenticator app and recovery codes, for example
/// after a lost phone. In the directory it runs with the helpdesk user's own rights. The user is told when
/// <see cref="NotificationsPolicy.AuthenticatorChanged"/> is on.
/// </summary>
public sealed partial class HelpdeskResetAuthenticatorOperation(
    HelpdeskActions actions, Authenticators authenticators, AuthenticatorThrottle throttle, SecurityNotices notices, ILogger<HelpdeskResetAuthenticatorOperation> logger) : IDirectoryWriteOperation
{
    public string Name => HelpdeskOperations.ResetAuthenticator;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, [HelpdeskAction.ResetAuthenticator], "reset authenticator app",
                (_, _, _, _) => Task.FromResult(authenticators.PolicyOrNull is { Enabled: true }
                    ? null
                    : new HelpdeskActions.Refusal(
                        r => BrokerResponse.Fail(r.Id, AuthenticatorErrorCodes.Disabled, "Authenticator apps aren't turned on here."), "authenticator apps are turned off")),
                ResetAsync, respond: null, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> ResetAsync(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken)
    {
        var outcome = await authenticators.ClearAsync(target.Account, helpdesk.Account, cancellationToken);
        if (outcome == AuthenticatorWriteOutcome.Written)
        {
            throttle.Reset(AuthenticatorUse.SignIn, target.Sid);
            throttle.Reset(AuthenticatorUse.Recovery, target.Sid);
            notices.ByHelpdesk(SecurityEvent.AuthenticatorReset, target.Sid, target.User.Summary.SamAccountName, helpdesk.Account);
            return AdminChangeOutcome.Done;
        }

        if (outcome == AuthenticatorWriteOutcome.Failed)
        {
            LogStoreRefused(logger, helpdesk.Account.SamAccountName, target.User.Summary.SamAccountName);
        }

        return outcome == AuthenticatorWriteOutcome.Denied ? AdminChangeOutcome.AccessDenied : AdminChangeOutcome.Failed;
    }

    [LoggerMessage(EventId = 7577, Level = LogLevel.Warning, Message = "Helpdesk {Helpdesk} couldn't reset the authenticator app of {Account}: the store refused the change.")]
    private static partial void LogStoreRefused(ILogger logger, string helpdesk, string account);
}
