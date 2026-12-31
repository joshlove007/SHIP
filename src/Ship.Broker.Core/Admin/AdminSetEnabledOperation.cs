using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.SetEnabled"/>. Admins can't disable themselves here.</summary>
public sealed class AdminSetEnabledOperation(
    AdminActions actions, IAdminDirectory directory, Registration.PendingApprovalMark pendingMark) : IDirectoryWriteOperation
{
    public string Name => AdminOperations.SetEnabled;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminSetEnabledRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Target, input.Enabled ? "enable" : "disable", alwaysNeedsRecentSignIn: false,
            (admin, user) => !input.Enabled && AdminSelfChanges.IsSelf(admin, user.Summary.Id, user.Summary.Sid)
                ? (AdminErrorCodes.SelfAction, "You can't disable your own account here.", "admin tried to disable their own account")
                : null,
            async (admin, user, ct) =>
            {
                var outcome = await directory.SetEnabledAsync(admin.Account, user.Summary.Id, input.Enabled, ct);
                if (outcome == AdminChangeOutcome.Done && input.Enabled)
                {
                    await pendingMark.ClearAsync(admin, user.Summary.Id, user.DistinguishedName, user.Summary.SamAccountName, user.Description, ct);
                }

                return outcome;
            },
            cancellationToken);
    }
}
