using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminAccountOperations.Get"/>: a user's Account tab, read as the admin.</summary>
public sealed class AdminAccountGetOperation(AdminGate gate, AdminObjects objects, AdminAccountTabs tabs) : IBrokerOperation
{
    public string Name => AdminAccountOperations.Get;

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

        return await tabs.ReadAsync(admin, target, cancellationToken) switch
        {
            null => AdminObjectActions.NotFound(request),
            { Tab.Target.Kind: not AdminObjectKind.User } => NotAUser(request),
            var read => BrokerResponse.Ok(request.Id, read.Tab),
        };
    }

    internal static BrokerResponse NotAUser(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AdminErrorCodes.WrongKind, "That isn't a user account.");
}
