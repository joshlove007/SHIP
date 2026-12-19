using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// <see cref="PasswordPolicyOperations.Delete"/>: deletes a fine-grained password policy as the admin (S4U), after the admin
/// typed its name. The people it applied to fall back to the next policy by precedence, or the domain's rules, so a policy
/// that reaches protected accounts follows the rules for those. One protected from accidental deletion isn't deleted, nor
/// one whose going would make the admin's own password expire at once (<see cref="PasswordPolicySelfGuard"/>).
/// </summary>
public sealed class PasswordPolicyDeleteOperation(PasswordSettingsObjects policies, PasswordPolicySelfGuard selfGuard) : IDirectoryWriteOperation
{
    private const string Action = "delete";

    public string Name => PasswordPolicyOperations.Delete;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordSettingsDeleteRequest>(request, out var input) || AdminTarget.Parse(input.Target)?.ObjectGuid is not { } id ||
            string.IsNullOrWhiteSpace(input.ConfirmName) || input.ConfirmName.Length > PasswordSettingsCreateRequest.MaxNameLength * 2)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await policies.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (policies.Objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        if (await policies.ReadAsync(admin.Account, id, cancellationToken) is not { } pso)
        {
            return policies.Refuse(request, admin, Action, id.ToString("D"), AdminErrorCodes.NotFound,
                "That password policy doesn't exist anymore, or you can't see it.", "no such password policy, or not visible to the admin");
        }

        if (policies.CheckChange(request, admin, Action, pso.Label) is { } refused)
        {
            return refused;
        }

        if (!string.Equals(input.ConfirmName.Trim(), pso.Name, StringComparison.Ordinal))
        {
            return policies.Refuse(request, admin, Action, pso.Label, PasswordPolicyErrorCodes.ConfirmationMismatch,
                $"Type the policy's name, {pso.Name}, exactly to delete it.", "the name typed to confirm doesn't match");
        }

        var (_, reachesProtected) = await policies.AppliesToAsync(admin.Account, pso, cancellationToken);
        if (policies.CheckProtected(request, admin, Action, pso, reachesProtected) is { } protectedRefusal)
        {
            return protectedRefusal;
        }

        if (await policies.Objects.Directory.IsProtectedFromDeletionAsync(admin.Account, pso.Id, cancellationToken) == true)
        {
            return policies.Refuse(request, admin, Action, pso.Label, PasswordPolicyErrorCodes.ProtectedFromDeletion,
                "This policy is protected from accidental deletion. Clear that in Active Directory Administrative Center first, then delete it here.",
                "protected from accidental deletion");
        }

        if (await selfGuard.CheckDeleteAsync(admin, pso, cancellationToken) is { } self)
        {
            return policies.Refuse(request, admin, Action, pso.Label, self.Code, self.Message, self.Reason);
        }

        var outcome = await policies.Lifecycle.DeleteAsync(admin.Account, pso.Id, subtree: false, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            return policies.Failed(request, admin, Action, pso.Label, outcome);
        }

        policies.Deleted(admin, pso);
        return BrokerResponse.Ok(request.Id, new PasswordSettingsDeleted(pso.Id, pso.Name));
    }
}
