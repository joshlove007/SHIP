using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary><see cref="AdminQueryOperations.Get"/>: one saved query the admin can see, with its definition, for the editor.</summary>
internal sealed class QueryGetOperation(QueryAccess access, SavedQueries saved) : IBrokerOperation
{
    public string Name => AdminQueryOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminQueryGetRequest>(request, out var input) || input.Id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Queries, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        try
        {
            return await saved.FindAsync(admin!.Account, input.Id, cancellationToken) is { } record
                ? BrokerResponse.Ok(request.Id, SavedQueries.ToContract(record, admin.Account))
                : access.RefuseQuery(request, admin, AdminQueryErrorCodes.UnknownQuery, "That saved query doesn't exist, or it's another admin's personal query.",
                    $"no saved query {input.Id:D} visible to the admin");
        }
        catch (SavedQueryStoreException ex)
        {
            return access.StoreFailed(request, admin!, ex);
        }
    }
}
