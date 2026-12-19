using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.PasswordRules"/>: the rules a typed password for one user must meet, for the checklist. Only
/// for helpdesk users who may reset passwords, and only for users they can help; it changes nothing, so no caller check.
/// </summary>
public sealed class HelpdeskPasswordRulesOperation(
    HelpdeskGate gate, HelpdeskTargets targets, HelpdeskPasswordPolicy passwords, PasswordQualityChecker quality) : IBrokerOperation
{
    public string Name => HelpdeskOperations.PasswordRules;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input) || HelpdeskActions.ParseTarget(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (helpdesk, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (helpdesk is null)
        {
            return refusal!;
        }

        var policy = gate.Policy;
        if (!policy.AllowPasswordReset)
        {
            return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.ActionOff, "The helpdesk isn't allowed to do that here.");
        }

        if (await targets.ReadAsync(helpdesk.Account, policy, target, cancellationToken) is not { } user)
        {
            return HelpdeskActions.NotFound(request);
        }

        if (user.Refusal is { } refused)
        {
            return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.Protected, refused);
        }

        if (quality.Rules is not { } rules)
        {
            return BrokerResponse.Fail(request.Id, PasswordQualityErrorCodes.RulesUnavailable, PasswordQualityChecker.UnavailableMessage);
        }

        return BrokerResponse.Ok(request.Id, await passwords.ForAsync(helpdesk.Account, user, rules, cancellationToken));
    }
}
