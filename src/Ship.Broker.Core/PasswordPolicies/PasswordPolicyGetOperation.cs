using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary><see cref="PasswordPolicyOperations.Get"/>: one fine-grained password policy with who it applies to, as the admin can read it.</summary>
public sealed class PasswordPolicyGetOperation(PasswordSettingsObjects policies) : IBrokerOperation
{
    public string Name => PasswordPolicyOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target)?.ObjectGuid is not { } id)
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

        return await policies.ReadAsync(admin.Account, id, cancellationToken) is { } pso
            ? BrokerResponse.Ok(request.Id, await policies.DetailsAsync(admin.Account, pso, cancellationToken))
            : BrokerResponse.Fail(request.Id, AdminErrorCodes.NotFound, "That password policy doesn't exist, or you can't see it.");
    }
}
