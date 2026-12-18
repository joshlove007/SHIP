using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.GetUser"/>, read as the admin.</summary>
public sealed class AdminGetUserOperation(AdminGate gate, IAdminDirectory directory) : IBrokerOperation
{
    public string Name => AdminOperations.GetUser;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        return await AdminActions.ReadAsync(directory, admin, target, cancellationToken) is { } user
            ? BrokerResponse.Ok(request.Id, user)
            : AdminActions.NotFound(request);
    }
}
