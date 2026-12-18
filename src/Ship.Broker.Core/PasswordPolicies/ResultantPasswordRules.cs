using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// The rules a new password for one account must meet: the fine-grained password policy that applies to it
/// (msDS-ResultantPSO), read with the broker's rights because people (and the helpdesk) can't read policies themselves, or the
/// domain's when none applies, <see cref="PasswordPoliciesPolicy.ShowOwnPolicy"/> is off, or it can't be read. Only the rules
/// leave here, never the policy's name. The <c>PasswordPolicies</c> section is read leniently: when it can't be used, the
/// domain's rules are used, and the domain controller still checks the real ones.
/// </summary>
public sealed class ResultantPasswordRules(IAccountDirectory accounts, IPasswordPolicyDirectory directory, IOptionsMonitor<PasswordPoliciesPolicy> policy)
{
    /// <summary>What <see cref="ForAsync"/> found.</summary>
    /// <param name="FineGrained">The rules are a fine-grained password policy's.</param>
    /// <param name="Unreadable">A policy applies, but it couldn't be read (<paramref name="Error"/>, when there was one), so these are the domain's.</param>
    public sealed record Result(PasswordPolicy Policy, bool FineGrained, bool Unreadable, Exception? Error);

    public async Task<Result> ForAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var domain = await accounts.GetPasswordPolicyAsync(cancellationToken);
        if (policy.CurrentOrNull()?.ShowOwnPolicy != true)
        {
            return new Result(domain, false, false, null);
        }

        try
        {
            var read = await directory.ReadResultantPolicyAsync(account, PasswordSettingsText.PasswordRuleAttributes, cancellationToken);
            if (!read.Applies)
            {
                return new Result(domain, false, false, null);
            }

            if (read.Policy is { } entry && PasswordSettingsText.IsPasswordSettings(entry) && PasswordSettingsText.PasswordRules(entry) is { } rules)
            {
                return new Result(rules, true, false, null);
            }

            return new Result(domain, false, true, null);
        }
#pragma warning disable CA1031 // The rules are advice; the domain controller checks the real ones, so the caller carries on with the domain's.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return new Result(domain, false, true, ex);
        }
    }
}
