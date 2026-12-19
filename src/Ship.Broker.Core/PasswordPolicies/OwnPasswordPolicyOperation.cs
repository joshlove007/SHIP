using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// <see cref="PasswordPolicyOperations.Own"/>: the rules a new password for the signed-in user must meet, for the
/// change-password checklist. When a fine-grained password policy applies to them (msDS-ResultantPSO) and
/// <see cref="PasswordPoliciesPolicy.ShowOwnPolicy"/> is on, its rules are read with the broker's rights (people can't read
/// policies themselves) and sent without its name; otherwise, or when it can't be read, the domain's. SHIP's own password
/// rules come on top, as <see cref="BrokerOperations.GetPasswordPolicy"/> adds them. Only a valid session gets an answer, and
/// only about its own account. The <c>PasswordPolicies</c> section is read leniently: when it can't be used, people see
/// the domain's rules and changing a password keeps working.
/// </summary>
public sealed partial class OwnPasswordPolicyOperation(
    SessionResolver sessions,
    ResultantPasswordRules resultant,
    PasswordQualityChecker quality,
    ILogger<OwnPasswordPolicyOperation> logger) : IBrokerOperation
{
    public string Name => PasswordPolicyOperations.Own;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var session))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(session, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        if (quality.Rules is not { } rules)
        {
            return BrokerResponse.Fail(request.Id, PasswordQualityErrorCodes.RulesUnavailable, PasswordQualityChecker.UnavailableMessage);
        }

        var read = await resultant.ForAsync(account, cancellationToken);
        if (read.Unreadable)
        {
            LogUnreadable(logger, read.Error, account.SamAccountName);
        }

        var own = rules.HasRules ? read.Policy with { Quality = rules.Describe() } : read.Policy;
        return BrokerResponse.Ok(request.Id, new OwnPasswordPolicy(own, read.FineGrained, read.Unreadable));
    }

    [LoggerMessage(EventId = 7486, Level = LogLevel.Warning, Message = "The fine-grained password policy of {Account} couldn't be read for the change-password checklist, so it showed the domain's rules.")]
    private static partial void LogUnreadable(ILogger logger, Exception? exception, string account);
}
