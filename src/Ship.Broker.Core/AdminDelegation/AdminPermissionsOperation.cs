using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// <see cref="AdminDelegationOperations.Permissions"/>: an object's owner and permissions, read as the admin (so only
/// someone allowed to read them sees them) and decoded. Any object the console shows, critical ones included: reading
/// changes nothing.
/// </summary>
public sealed class AdminPermissionsOperation(AdminDelegationActions actions) : IBrokerOperation
{
    private const string Action = "read permissions";

    public string Name => AdminDelegationOperations.Permissions;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { ObjectGuid: not null } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (state, missing) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
        if (state is null)
        {
            return missing!;
        }

        var (descriptor, unreadable) = await actions.ReadSecurityAsync(request, admin, state, Action, cancellationToken);
        if (descriptor is null)
        {
            return unreadable!;
        }

        return BrokerResponse.Ok(request.Id, await actions.PermissionsAsync(admin, state, descriptor, cancellationToken));
    }
}
