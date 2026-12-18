using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// <see cref="AdminQueryOperations.Save"/>: saves a query from the builder, personal or shared. The definition is compiled
/// as the admin first, so a query that couldn't run (a group that doesn't exist, a hidden attribute) is never saved.
/// </summary>
internal sealed partial class QuerySaveOperation(QueryAccess access, SavedQueries saved, CustomQueries custom, TimeProvider timeProvider, ILogger<QuerySaveOperation> logger)
    : IBrokerOperation
{
    public string Name => AdminQueryOperations.Save;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminQuerySaveRequest>(request, out var input) || input.Id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Queries, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var name = SavedQueries.CleanText(input.Name, AdminQuerySaveRequest.MaxNameLength, required: true);
        var description = SavedQueries.CleanText(input.Description, AdminQuerySaveRequest.MaxDescriptionLength, required: false);
        if (name is null || description is null)
        {
            return access.RefuseQuery(request, admin!, AdminQueryErrorCodes.InvalidQuery,
                $"Give the query a name of up to {AdminQuerySaveRequest.MaxNameLength} characters, and a description of up to {AdminQuerySaveRequest.MaxDescriptionLength}, on one line each.",
                "the name or description doesn't fit");
        }

        var (_, problem) = await custom.CompileAsync(admin!.Account, name, input.Definition, timeProvider.GetUtcNow(), cancellationToken);
        if (problem is not null)
        {
            return access.RefuseQuery(request, admin, AdminQueryErrorCodes.InvalidQuery, problem, "the query can't run: " + problem);
        }

        try
        {
            var (record, code, message) = await saved.SaveAsync(admin.Account, input.Id, name, description.Length == 0 ? null : description, input.Shared, input.Definition, cancellationToken);
            if (record is null)
            {
                return access.RefuseQuery(request, admin, code!, message!, message!);
            }

            LogSaved(logger, admin.Account.SamAccountName, record.Name, record.Id, record.Shared ? "shared with every admin" : "personal");
            return BrokerResponse.Ok(request.Id, SavedQueries.ToContract(record, admin.Account));
        }
        catch (SavedQueryStoreException ex)
        {
            return access.StoreFailed(request, admin, ex);
        }
    }

    [LoggerMessage(EventId = 7353, Level = LogLevel.Information, Message = "Admin {Admin} saved query \"{Name}\" ({Id}), {Scope}.")]
    private static partial void LogSaved(ILogger logger, string admin, string name, Guid id, string scope);
}
