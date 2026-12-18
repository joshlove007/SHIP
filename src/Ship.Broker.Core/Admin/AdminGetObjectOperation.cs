using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminObjectOperations.Get"/>: any object's details, read as the admin.</summary>
public sealed class AdminGetObjectOperation(AdminGate gate, AdminObjects objects) : IBrokerOperation
{
    public string Name => AdminObjectOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        return await objects.ReadAsync(admin.Account, target, cancellationToken) is { } state
            ? BrokerResponse.Ok(request.Id, state.Details)
            : AdminObjectActions.NotFound(request);
    }
}
