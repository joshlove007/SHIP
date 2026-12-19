using Microsoft.Extensions.Logging;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The rules a new password from the helpdesk must meet: the fine-grained password policy of the user being helped (read the
/// way their own change-password checklist reads it, <see cref="ResultantPasswordRules"/>) or the domain's, with SHIP's own
/// password rules on top. Generated passwords and the typed password's checklist both follow them.
/// </summary>
public sealed partial class HelpdeskPasswordPolicy(ResultantPasswordRules resultant, ILogger<HelpdeskPasswordPolicy> logger)
{
    public async Task<HelpdeskPasswordRules> ForAsync(DirectoryAccount helpdesk, HelpdeskTarget target, PasswordRulesPolicy? rules, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(target);
        var read = await resultant.ForAsync(target.Account, cancellationToken);
        if (read.Unreadable)
        {
            LogUnreadable(logger, read.Error, helpdesk.SamAccountName, target.Label);
        }

        return new HelpdeskPasswordRules(rules is { HasRules: true } ? read.Policy with { Quality = rules.Describe() } : read.Policy, read.FineGrained);
    }

    [LoggerMessage(EventId = 7580, Level = LogLevel.Warning, Message = "Helpdesk {Helpdesk}: the fine-grained password policy of {Target} couldn't be read, so its new password followed the domain's rules.")]
    private static partial void LogUnreadable(ILogger logger, Exception? exception, string helpdesk, string target);
}
