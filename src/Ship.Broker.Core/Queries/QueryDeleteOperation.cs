using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// <see cref="AdminQueryOperations.Delete"/>: deletes a saved query the admin can see (their own, or a shared one) and
/// answers with the catalog as it is now.
/// </summary>
internal sealed partial class QueryDeleteOperation(QueryAccess access, SavedQueries saved, QueryCatalog catalog, ILogger<QueryDeleteOperation> logger) : IBrokerOperation
{
    public string Name => AdminQueryOperations.Delete;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminQueryDeleteRequest>(request, out var input) || input.Id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Queries, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        try
        {
            if (await saved.DeleteAsync(admin!.Account, input.Id, cancellationToken) is not { } deleted)
            {
                return access.RefuseQuery(request, admin, AdminQueryErrorCodes.UnknownQuery, "That saved query doesn't exist anymore.", $"no saved query {input.Id:D} visible to the admin");
            }

            LogDeleted(logger, admin.Account.SamAccountName, deleted.Name, deleted.Id, deleted.Shared ? "shared" : "personal");
        }
        catch (SavedQueryStoreException ex)
        {
            return access.StoreFailed(request, admin!, ex);
        }

        return BrokerResponse.Ok(request.Id, await catalog.BuildAsync(request, admin, policy!, cancellationToken));
    }

    [LoggerMessage(EventId = 7354, Level = LogLevel.Information, Message = "Admin {Admin} deleted {Scope} saved query \"{Name}\" ({Id}).")]
    private static partial void LogDeleted(ILogger logger, string admin, string name, Guid id, string scope);
}
