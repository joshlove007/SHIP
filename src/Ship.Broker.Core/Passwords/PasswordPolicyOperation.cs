using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

/// <summary><see cref="BrokerOperations.GetPasswordPolicy"/>: the domain's password rules, so the portal can explain them. Anonymous.</summary>
public sealed class PasswordPolicyOperation(IAccountDirectory directory) : IBrokerOperation
{
    public string Name => BrokerOperations.GetPasswordPolicy;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerResponse.Ok(request.Id, await directory.GetPasswordPolicyAsync(cancellationToken));
}
