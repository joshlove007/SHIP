using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// <see cref="AdminQueryOperations.BulkApply"/>: applies part of a previewed plan, as the admin. Only objects the preview said
/// would change, and haven't been applied yet, can be named; each is read and checked again first, so a change made since
/// the preview is respected. One object failing doesn't stop the rest. The plan's summary event follows its last object.
/// </summary>
internal sealed class BulkApplyOperation(QueryAccess access, BulkActions actions, BulkPlans plans) : IDirectoryWriteOperation
{
    public string Name => AdminQueryOperations.BulkApply;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminBulkApplyRequest>(request, out var input) || input.PlanId == Guid.Empty ||
            input.Targets is not { Count: > 0 and <= AdminBulkApplyRequest.MaxTargets } ||
            input.Targets.Contains(Guid.Empty) || input.Targets.Distinct().Count() != input.Targets.Count)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // One confirm for the whole action, however many parts it takes.
        Sessions.ConfirmFlow.Join($"plan:{input.PlanId:N}");

        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, QueryAccess.Need.Bulk, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (plans.Find(input.PlanId, admin!) is not { } plan)
        {
            return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.PlanExpired,
                "This preview has expired or was already applied. Preview the changes again.", $"no open plan {input.PlanId:D} of this admin");
        }

        // Checked in the same step that starts applying: a request that finished meanwhile may have applied these objects
        // or closed the plan.
        switch (plan.TryBeginApply(input.Targets))
        {
            case BulkPlan.Start.Closed:
                return access.RefuseBulk(request, admin!, AdminQueryErrorCodes.PlanExpired,
                    "This preview has expired or was already applied. Preview the changes again.", $"plan {input.PlanId:D} was closed");
            case BulkPlan.Start.Busy:
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "This bulk action is already being applied. Wait for it to finish.");
            case BulkPlan.Start.NotPending:
                return BrokerRequests.InvalidRequest(request);
        }

        try
        {
            var (target, refused) = await actions.PrepareAsync(admin!, plan.Request, policy!, cancellationToken);
            if (refused is { } why)
            {
                return access.RefuseBulk(request, admin!, why.Code, why.Message, why.Reason);
            }

            var outcomes = new List<AdminBulkOutcome>();
            foreach (var id in input.Targets)
            {
                using var item = AuditScope.Item();
                // Named before it's read, so a read that fails still names the object it was for (event 2006).
                AuditScope.AddTarget(id, null);
                var outcome = await actions.ApplyAsync(admin!, target!, plan.Id, id, plan.Pending(id)!, plan.Expected(id), cancellationToken);
                plan.Record(id, outcome.State);
                outcomes.Add(outcome);
            }

            var remaining = plan.Remaining;
            return BrokerResponse.Ok(request.Id, new AdminBulkApplyResult(outcomes, remaining, remaining == 0 ? plans.End(plan, "was applied") : null));
        }
        finally
        {
            plan.EndApply();
        }
    }
}
