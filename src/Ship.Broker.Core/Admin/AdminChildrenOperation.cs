using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminObjectOperations.Children"/>: one level of the domain tree, or a container's contents, read as the admin.</summary>
public sealed class AdminChildrenOperation(AdminGate gate, AdminObjects objects) : IBrokerOperation
{
    public string Name => AdminObjectOperations.Children;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminChildrenRequest>(request, out var input) ||
            !AdminObjectText.IsValidQuery(input.Query, AdminChildrenRequest.MaxQueryLength) || input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        AdminTarget? parent = null;
        if (input.Parent is not null && (parent = AdminTarget.Parse(input.Parent)) is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var pageSize = Math.Clamp(input.PageSize, 1, AdminChildrenRequest.MaxPageSize);
        if ((long)(input.Page + 1) * pageSize > AdminObjects.MaxScanned)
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

        var result = await objects.ChildrenAsync(admin.Account, parent, input.ContainersOnly, input.Advanced, input.Query?.Trim() ?? string.Empty, input.Page, pageSize, cancellationToken);
        return result is null ? AdminObjectActions.NotFound(request) : BrokerResponse.Ok(request.Id, result);
    }
}
