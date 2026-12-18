using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.SetEnabled"/>. Admins can't disable themselves here.</summary>
public sealed class AdminSetEnabledOperation(AdminActions actions, IAdminDirectory directory) : IBrokerOperation
{
    public string Name => AdminOperations.SetEnabled;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminSetEnabledRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Target, input.Enabled ? "enable" : "disable", alwaysNeedsRecentSignIn: false,
            (admin, user) => !input.Enabled && string.Equals(admin.Account.Sid, user.Summary.Sid, StringComparison.OrdinalIgnoreCase)
                ? (AdminErrorCodes.SelfAction, "You can't disable your own account here.", "admin tried to disable their own account")
                : null,
            (admin, user, ct) => directory.SetEnabledAsync(admin.Account, user.Summary.Id, input.Enabled, ct),
            cancellationToken);
    }
}
