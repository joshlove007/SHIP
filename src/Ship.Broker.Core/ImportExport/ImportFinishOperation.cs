using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// <see cref="AdminImportExportOperations.Finish"/>: stops an import before every row was applied (the admin pressed Stop, or
/// left the preview), with its summary event. Stopping only ever changes less, so it needs no recent sign-in.
/// </summary>
internal sealed class ImportFinishOperation(ImportExportAccess access, ImportPlans plans) : IBrokerOperation
{
    public string Name => AdminImportExportOperations.Finish;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminImportFinishRequest>(request, out var input) || input.PlanId == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, _, refusal) = await access.EnterAsync(request, input.Session, ImportExportAccess.Need.StopImport, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (plans.Find(input.PlanId, admin!) is not { } plan)
        {
            return access.Refuse(request, admin!, AdminImportExportErrorCodes.PlanExpired, "This import has already finished or expired.", $"no open import plan {input.PlanId:D} of this admin");
        }

        switch (plan.TryBeginApply([]))
        {
            case ImportPlan.Start.Closed:
                return access.Refuse(request, admin!, AdminImportExportErrorCodes.PlanExpired, "This import has already finished or expired.", $"import plan {input.PlanId:D} was closed");
            case ImportPlan.Start.Busy:
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "This import is still being applied. Try again in a moment.");
        }

        try
        {
            return BrokerResponse.Ok(request.Id, plans.End(plan, "was stopped"));
        }
        finally
        {
            plan.EndApply();
        }
    }
}
