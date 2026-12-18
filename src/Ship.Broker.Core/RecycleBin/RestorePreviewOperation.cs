using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary><see cref="RecycleBinOperations.RestorePreview"/>: where a deleted object would go back to and what stops it, as the admin. Changes nothing.</summary>
public sealed class RestorePreviewOperation(RecycleBinActions actions, RestorePlans plans) : IBrokerOperation
{
    private const string Action = "restore preview";

    public string Name => RecycleBinOperations.RestorePreview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { ObjectGuid: { } id })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterRecycleBinAsync(request, input.Session, Action, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (await actions.ReadDeletedAsync(admin, id, cancellationToken) is not { } target)
        {
            return actions.Refuse(request, admin, Action, id.ToString("D"), AdminErrorCodes.NotFound,
                "That deleted object doesn't exist anymore, or you can't see it.", "no such deleted object, or not visible to the admin");
        }

        var plan = await plans.PlanAsync(admin, target, cancellationToken);
        return BrokerResponse.Ok(request.Id, plan.ToPreview());
    }
}
