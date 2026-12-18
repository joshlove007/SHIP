using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary><see cref="AdminLifecycleOperations.DeletePreview"/>: what deleting an object would lose, read as the admin. Changes nothing.</summary>
public sealed class AdminDeletePreviewOperation(AdminLifecycleActions actions, AdminDeletions deletions) : IBrokerOperation
{
    public string Name => AdminLifecycleOperations.DeletePreview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (state, missing) = await actions.ReadAsync(request, admin, target, "delete (preview)", cancellationToken);
        if (state is null)
        {
            return missing!;
        }

        var plan = await deletions.PlanAsync(admin, state, actions.Policy, cancellationToken);
        return BrokerResponse.Ok(request.Id, plan.Preview);
    }
}
