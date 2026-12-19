using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.Unlock"/>.</summary>
public sealed class AdminUnlockOperation(AdminActions actions, IAdminDirectory directory) : IDirectoryWriteOperation
{
    public string Name => AdminOperations.Unlock;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "unlock", alwaysNeedsRecentSignIn: false, check: null,
                (admin, user, ct) => directory.UnlockAsync(admin.Account, user.Summary.Id, ct), cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));
}
