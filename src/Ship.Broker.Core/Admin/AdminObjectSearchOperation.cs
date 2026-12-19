using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminObjectOperations.Search"/>: groups, computers, containers or possible members by name, across the domain, as the admin.</summary>
public sealed class AdminObjectSearchOperation(AdminGate gate, AdminObjects objects) : IBrokerOperation
{
    public string Name => AdminObjectOperations.Search;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectSearchRequest>(request, out var input) || !Enum.IsDefined(input.Filter) ||
            !AdminObjectText.IsValidQuery(input.Query, AdminObjectSearchRequest.MaxQueryLength) || input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var pageSize = Math.Clamp(input.PageSize, 1, AdminObjectSearchRequest.MaxPageSize);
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

        return BrokerResponse.Ok(request.Id, await objects.SearchAsync(admin.Account, input.Filter, input.Query?.Trim() ?? string.Empty, input.Page, pageSize, input.Advanced, cancellationToken));
    }
}
