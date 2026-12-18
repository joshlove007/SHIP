using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminAccountOperations.GetOrganization"/>: a user's Organization tab, read as the admin.</summary>
public sealed class AdminOrganizationGetOperation(AdminGate gate, AdminObjects objects, AdminOrganizationTabs tabs) : IBrokerOperation
{
    public string Name => AdminAccountOperations.GetOrganization;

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

        return await tabs.ReadAsync(admin.Account, target, cancellationToken) switch
        {
            null => AdminObjectActions.NotFound(request),
            { Tab.Target.Kind: not AdminObjectKind.User } => AdminAccountGetOperation.NotAUser(request),
            var (_, tab) => BrokerResponse.Ok(request.Id, tab),
        };
    }
}
