using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary><see cref="AdminQueryOperations.ExportNext"/>: the next part of an export the same admin started.</summary>
internal sealed class QueryExportNextOperation(QueryAccess access, QueryExports exports) : IBrokerOperation
{
    public string Name => AdminQueryOperations.ExportNext;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminQueryExportNextRequest>(request, out var input) || input.Export == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Queries, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        return exports.Next(admin!.Account.Sid, input.Export) is { } page
            ? BrokerResponse.Ok(request.Id, page)
            : access.RefuseQuery(request, admin, AdminQueryErrorCodes.ExportExpired, "This download took too long and the rest of it is gone. Download it again.",
                $"no open export {input.Export:D} of this admin");
    }
}
