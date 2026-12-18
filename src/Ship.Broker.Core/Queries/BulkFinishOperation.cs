using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// <see cref="AdminQueryOperations.BulkFinish"/>: stops a plan before all of it was applied (the admin pressed Stop, or closed
/// the preview), with its summary event. Stopping only ever changes less, so it needs neither a recent sign-in nor bulk
/// actions still being allowed.
/// </summary>
internal sealed class BulkFinishOperation(QueryAccess access, BulkPlans plans) : IBrokerOperation
{
    public string Name => AdminQueryOperations.BulkFinish;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminBulkFinishRequest>(request, out var input) || input.PlanId == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.StopBulk, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (plans.Find(input.PlanId, admin!) is not { } plan)
        {
            return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.PlanExpired, "This bulk action has already finished or expired.", $"no open plan {input.PlanId:D} of this admin");
        }

        switch (plan.TryBeginApply([]))
        {
            case BulkPlan.Start.Closed:
                return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.PlanExpired, "This bulk action has already finished or expired.", $"plan {input.PlanId:D} was closed");
            case BulkPlan.Start.Busy:
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "This bulk action is still being applied. Try again in a moment.");
        }

        return BrokerResponse.Ok(request.Id, plans.End(plan, "was stopped"));
    }
}
