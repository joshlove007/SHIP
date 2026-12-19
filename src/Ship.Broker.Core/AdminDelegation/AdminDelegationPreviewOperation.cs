using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// <see cref="AdminDelegationOperations.Preview"/>: exactly the permission entries a delegation would add to an OU, with the
/// warnings to confirm. Changes nothing.
/// </summary>
public sealed class AdminDelegationPreviewOperation(AdminDelegationActions actions, AdminDelegationPlanner planner) : IBrokerOperation
{
    private const string Action = "preview delegate control";

    public string Name => AdminDelegationOperations.Preview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminDelegationRequest>(request, out var input) || !AdminDelegationPlanner.IsValid(input) ||
            AdminDelegationPlanner.CheckTarget(request, input) is not null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (plan, refused) = await planner.PlanAsync(request, admin, input, Action, cancellationToken);
        if (plan is null)
        {
            return refused!;
        }

        return BrokerResponse.Ok(request.Id, new AdminDelegationPreview(
            plan.State.Details.Summary, plan.Trustees, AdminDelegationPlanner.Describe(plan), plan.Planned.Count - plan.ToAdd.Count, plan.Warnings, plan.Token));
    }
}
