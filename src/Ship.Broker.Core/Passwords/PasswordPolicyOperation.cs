using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

/// <summary>
/// <see cref="BrokerOperations.GetPasswordPolicy"/>: the domain's password rules and SHIP's own on top (without the banned
/// words), so the portal can explain them. Anonymous. Refused while SHIP's rules can't be used, since no new password is
/// accepted then.
/// </summary>
public sealed class PasswordPolicyOperation(IAccountDirectory directory, PasswordQualityChecker quality) : IBrokerOperation
{
    public string Name => BrokerOperations.GetPasswordPolicy;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (quality.Rules is not { } rules)
        {
            return BrokerResponse.Fail(request.Id, PasswordQualityErrorCodes.RulesUnavailable, PasswordQualityChecker.UnavailableMessage);
        }

        var policy = await directory.GetPasswordPolicyAsync(cancellationToken);
        return BrokerResponse.Ok(request.Id, rules.HasRules ? policy with { Quality = rules.Describe() } : policy);
    }
}
