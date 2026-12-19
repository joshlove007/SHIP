using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary>
/// <see cref="AdminHistoryOperations.Attributes"/>: an object's attribute history from its replication metadata, read as the
/// admin, so Active Directory decides what they may see. Any object the admin can read in the domain, critical ones included:
/// nothing changes. Audited (7502).
/// </summary>
public sealed class AttributeHistoryOperation(HistoryAccess access, AttributeHistory history) : IBrokerOperation
{
    private const string Action = "attribute history";

    public string Name => AdminHistoryOperations.Attributes;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, HistoryAccess.Need.AttributeHistory, Action, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        // Looking at the history isn't something done to the object, so it isn't named as this request's target (see ActivityRunner).
        AdminObjectState? state;
        using (AuditScope.Item())
        {
            state = await access.Objects.ReadAsync(admin!.Account, target, cancellationToken);
        }

        if (state is null)
        {
            return access.Refuse(request, admin!, Action, AdminErrorCodes.NotFound, "That object doesn't exist, or you can't see it.",
                $"no object {target}, or not visible to the admin");
        }

        var result = await history.ReadAsync(admin!.Account, state, cancellationToken);
        access.HistoryShown(admin, state, result.Unreadable);
        return BrokerResponse.Ok(request.Id, result);
    }
}
