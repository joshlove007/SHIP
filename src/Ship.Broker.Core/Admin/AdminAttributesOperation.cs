using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminObjectOperations.Attributes"/>: the "All attributes" sheet of any object, read as the admin.</summary>
public sealed class AdminAttributesOperation(AdminGate gate, AdminObjects objects, AdminAttributeSheets sheets) : IBrokerOperation
{
    public string Name => AdminObjectOperations.Attributes;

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

        return await sheets.ReadAsync(admin.Account, target, cancellationToken) is { } source
            ? BrokerResponse.Ok(request.Id, sheets.Build(source, editor: admin))
            : AdminObjectActions.NotFound(request);
    }
}
