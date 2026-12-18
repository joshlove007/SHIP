using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminObjectOperations.Members"/>: a page of a group's direct members, read as the admin.</summary>
public sealed class AdminGroupMembersOperation(AdminGate gate, AdminObjects objects) : IBrokerOperation
{
    public string Name => AdminObjectOperations.Members;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminMembersRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target ||
            !AdminObjectText.IsValidQuery(input.Query, AdminMembersRequest.MaxQueryLength) || input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var pageSize = Math.Clamp(input.PageSize, 1, AdminMembersRequest.MaxPageSize);
        if ((long)(input.Page + 1) * pageSize > AdminObjects.MaxValues)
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

        if (await objects.ReadAsync(admin.Account, target, cancellationToken) is not { } group)
        {
            return AdminObjectActions.NotFound(request);
        }

        return group.Details.Summary.Kind != AdminObjectKind.Group
            ? BrokerResponse.Fail(request.Id, AdminErrorCodes.WrongKind, "That isn't a group.")
            : BrokerResponse.Ok(request.Id, await objects.MembersAsync(admin.Account, group, input.Query?.Trim() ?? string.Empty, input.Page, pageSize, cancellationToken));
    }
}
