using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.LinkCheck"/>: whether a "set your password" link still works, and for whom. Anonymous: every
/// link that doesn't work (unknown, expired, used, or links turned off since) gets the same answer, no sooner than the
/// broker's failure floor. A working link also gets the rules the new password must meet: the account's fine-grained password
/// policy's (read with the broker's rights, never named) or the domain's, with SHIP's on top, as the account's own
/// change-password checklist shows them.
/// </summary>
public sealed partial class HelpdeskLinkCheckOperation(
    HelpdeskLinks links,
    IOptionsMonitor<HelpdeskPolicy> policy,
    IAccountDirectory accounts,
    ResultantPasswordRules resultant,
    PasswordQualityChecker quality,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    ILogger<HelpdeskLinkCheckOperation> logger)
    : IBrokerOperation
{
    public const string InvalidMessage = "This link doesn't work any more. It may have expired or been used already. Ask your helpdesk for a new one.";

    public string Name => HelpdeskOperations.LinkCheck;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskLinkRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var started = timeProvider.GetTimestamp();
        // An admin's invite doesn't depend on the helpdesk being on.
        if (links.Find(input.Token) is { } link &&
            (link.FromAdmin || policy.CurrentOrNull() is { Enabled: true, AllowPasswordReset: true, AllowSetPasswordLink: true }))
        {
            var rules = await RulesAsync(link, cancellationToken);
            return BrokerResponse.Ok(request.Id, new HelpdeskLinkInfo(link.SamAccountName, link.DisplayName, link.ExpiresAt, rules, rules is null));
        }

        LogRefused(logger);
        await HoldAsync(options, timeProvider, started, cancellationToken);
        return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.LinkInvalid, InvalidMessage);
    }

    /// <summary>The rules for the link's account; null when SHIP's rules or the domain's can't be read (the page asks again).</summary>
    private async Task<PasswordPolicy?> RulesAsync(HelpdeskLink link, CancellationToken cancellationToken)
    {
        if (quality.Rules is not { } rules)
        {
            LogRulesUnreadable(logger, null, link.SamAccountName);
            return null;
        }

        try
        {
            PasswordPolicy found;
            if (await accounts.FindBySidAsync(link.TargetSid, cancellationToken) is { } account)
            {
                var read = await resultant.ForAsync(account, cancellationToken);
                if (read.Unreadable)
                {
                    LogRulesUnreadable(logger, read.Error, link.SamAccountName);
                }

                found = read.Policy;
            }
            else
            {
                // The link won't work once it's used; until then the domain's rules are all there is to show.
                found = await accounts.GetPasswordPolicyAsync(cancellationToken);
            }

            return rules.HasRules ? found with { Quality = rules.Describe() } : found;
        }
#pragma warning disable CA1031 // The rules are advice for the checklist; the page asks again and the domain controller checks the real ones.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogRulesUnreadable(logger, ex, link.SamAccountName);
            return null;
        }
    }

    /// <summary>Waits out what's left of <see cref="BrokerOperationOptions.MinimumFailureDuration"/> since <paramref name="started"/>.</summary>
    internal static async Task HoldAsync(BrokerOperationOptions options, TimeProvider timeProvider, long started, CancellationToken cancellationToken)
    {
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }
    }

    [LoggerMessage(EventId = 7570, Level = LogLevel.Warning, Message = "A set-password link was refused: it's unknown, expired or used, or links are turned off.")]
    private static partial void LogRefused(ILogger logger);

    [LoggerMessage(EventId = 7581, Level = LogLevel.Warning, Message = "The password rules of {Account} couldn't be read for their set-password link, so the page shows the domain's or asks again.")]
    private static partial void LogRulesUnreadable(ILogger logger, Exception? exception, string account);
}
